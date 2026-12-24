// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Interoperability with a third-party platform (R-071).
 *
 * R-071 is the S2 condition of the interoperability theorem in KRS-018: every platform in an
 * interoperability relationship must issue W3C-verifiable DID and VC identities. It matters here for a
 * reason beyond the requirement's own wording - `Strong()` in KRS-006 is a passport whose C2 to C4
 * claims come from a party independent of the agent, and no passport can reach `Strong()` unless some
 * other platform is able to issue those claims. This module is what a partner platform has to satisfy
 * before its claims count.
 *
 * The paper's Theorem 1 states four necessary and sufficient conditions, and this build checks all
 * four rather than S2 alone, because a partner that fails the others is not a partner either:
 *
 *   S1 ontological compatibility - `Gap(O_A, O_B) <= 0.60` (KRS-018 §3.1, definition of the gap)
 *   S2 identity compatibility    - each platform issues W3C DID and VC identities
 *   S3 minimum security          - each platform applies differential privacy with epsilon <= 5.0
 *   S4 economic compatibility    - each platform has a settlement mechanism
 *
 * Definition 14 then grades a platform Provisional (S2 + S4 only), Registered (S1 to S4 and six
 * months of activity) or Certified (Registered, an independent audit, and eighteen months).
 *
 * KRS-036 adds the part the theorem leaves open - how a reputation crosses a network boundary. Its
 * equivalence coefficient rho, its three federation tiers and its ceiling on a transferred score are
 * built here too, because a federation that accepts a partner but lets its reputation arrive at full
 * strength is exactly the transfer the paper's trust-monotonicity theorem forbids.
 *
 * **What this does not do.** It does not resolve a partner's DID document, check a method's registry
 * status, or verify a credential: those are fetches and signature checks, and they belong to the
 * caller with keys it trusts. What it does is refuse a declaration that cannot meet a condition, name
 * the condition, and never round a gap or a coefficient in the partner's favour.
 */

import { PassportError } from "./issue.js";

/** The two encodings the W3C Verifiable Credentials Data Model defines. */
export const W3C_CREDENTIAL_FORMATS = ["vc+ld+json", "vc+jwt"] as const;

/** The ontology gap above which KRS-018 Theorem 1 fails S1. */
export const MAX_ONTOLOGY_GAP = 0.6;

/** The differential-privacy budget above which S3 fails. */
export const MAX_DP_EPSILON = 5.0;

/** A platform's declared identity surface: what it issues, not what it promises. */
export interface PlatformIdentity {
  /** DID methods the platform issues under, as bare method names (`web`, `key`) or full `did:` prefixes. */
  did_methods: string[];
  /** Credential encodings the platform issues. A W3C encoding has to be among them. */
  credential_formats: string[];
}

/** What a platform declares about itself before an interoperability relationship. */
export interface PlatformDeclaration {
  /** The platform's own identifier - a DID or a URI. */
  platform_id: string;
  identity: PlatformIdentity;
  /** The concepts the platform's ontology names, used for the S1 gap. */
  ontology: { concepts: string[] };
  /** The platform's privacy mechanism and its budget. */
  privacy: { mechanism: string; epsilon: number };
  /** The platform's settlement mechanism. */
  settlement: { mechanism: string };
  /** When the platform began operating, RFC 3339. Needed for Registered and Certified. */
  active_since?: string;
  /** An independent audit, when the platform claims one. */
  audit?: { independent: boolean; at: string };
}

/** One condition of Theorem 1, and why it passed or failed. */
export interface ConditionRead {
  ok: boolean;
  detail: string;
}

/** The result of putting two platform declarations against Theorem 1. */
export interface InteroperabilityVerdict {
  /** True only when all four conditions hold. */
  interop: boolean;
  /** `Gap(O_A, O_B)`, the figure S1 is judged on. */
  gap: number;
  conditions: { S1: ConditionRead; S2: ConditionRead; S3: ConditionRead; S4: ConditionRead };
  /** KRS-018 definition 14. */
  accreditation: "none" | "provisional" | "registered" | "certified";
  /** Every condition that failed, in the paper's order, each naming what was wrong. */
  refusals: string[];
}

function asRecord(value: unknown, what: string): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new PassportError(`${what} is not a record: a platform declaration is an object, got ${typeof value}`);
  }
  return value as Record<string, unknown>;
}

function strings(value: unknown, what: string): string[] {
  if (!Array.isArray(value) || value.some((entry) => typeof entry !== "string")) {
    throw new PassportError(`${what} has to be a list of strings, got ${JSON.stringify(value ?? null)}`);
  }
  return value as string[];
}

/** A DID method as a bare name: `did:web` and `web` are the same method. */
function methodName(method: string): string {
  return method.startsWith("did:") ? method.slice(4) : method;
}

/**
 * `Gap(O_A, O_B) = 1 - |C_A ∩ C_B| / |C_A ∪ C_B|` (KRS-018 §3.1).
 *
 * The intersection is exact here: the paper's `∩sem` is a semantic match, and a caller that has a
 * concept map between the two ontologies passes concepts already normalised into one vocabulary. Two
 * empty ontologies are a gap of 1, not 0 - a platform that names no concepts is not compatible with
 * anything, and returning 0 would let it pass S1 on nothing.
 */
export function ontologyGap(a: readonly string[], b: readonly string[]): number {
  const left = new Set(a);
  const right = new Set(b);
  const union = new Set([...left, ...right]);
  if (union.size === 0) return 1;
  let shared = 0;
  for (const concept of left) if (right.has(concept)) shared += 1;
  return 1 - shared / union.size;
}

/** S2: does this platform issue W3C DID and VC identities at all? */
function identityCondition(platform: PlatformDeclaration): ConditionRead {
  const methods = platform.identity.did_methods.map(methodName).filter((method) => /^[a-z0-9]+$/.test(method));
  if (methods.length === 0) {
    return {
      ok: false,
      detail: `${platform.platform_id} issues no W3C DID: S2 asks for a DID identity, and the declaration names no well-formed did: method`,
    };
  }
  const formats = platform.identity.credential_formats.map((format) => format.toLowerCase());
  const w3c = formats.filter((format) => (W3C_CREDENTIAL_FORMATS as readonly string[]).includes(format));
  if (w3c.length === 0) {
    return {
      ok: false,
      detail: `${platform.platform_id} issues no W3C Verifiable Credential: S2 asks for a VC identity, and its formats (${formats.join(", ") || "none"}) are none of ${W3C_CREDENTIAL_FORMATS.join(", ")}`,
    };
  }
  return {
    ok: true,
    detail: `${platform.platform_id} issues DIDs under ${methods.join(", ")} and credentials as ${w3c.join(", ")}`,
  };
}

function privacyCondition(platform: PlatformDeclaration): ConditionRead {
  const { mechanism, epsilon } = platform.privacy;
  if (mechanism !== "differential-privacy") {
    return { ok: false, detail: `${platform.platform_id} applies no differential privacy: S3 names it as the minimum` };
  }
  if (!Number.isFinite(epsilon) || epsilon > MAX_DP_EPSILON) {
    return {
      ok: false,
      detail: `${platform.platform_id} states epsilon ${epsilon}, and S3 admits at most ${MAX_DP_EPSILON}`,
    };
  }
  return { ok: true, detail: `${platform.platform_id} applies differential privacy at epsilon ${epsilon}` };
}

function settlementCondition(platform: PlatformDeclaration): ConditionRead {
  const mechanism = platform.settlement.mechanism;
  if (typeof mechanism !== "string" || mechanism.trim().length === 0) {
    return { ok: false, detail: `${platform.platform_id} names no settlement mechanism, and S4 requires one both parties accept` };
  }
  return { ok: true, detail: `${platform.platform_id} settles through ${mechanism}` };
}

const MONTH_MS = 30 * 24 * 60 * 60 * 1000;

function monthsBetween(from: string, to: string): number {
  const start = Date.parse(from);
  const end = Date.parse(to);
  if (Number.isNaN(start) || Number.isNaN(end)) {
    throw new PassportError(`a platform's active_since and the check time have to be RFC 3339 timestamps, got ${JSON.stringify(from)} and ${JSON.stringify(to)}`);
  }
  if (end < start) return 0;
  return Math.floor((end - start) / MONTH_MS);
}

/**
 * KRS-018 definition 14: Provisional needs S2 and S4 only, Registered needs all four and six months of
 * activity, Certified adds an independent audit and eighteen months.
 */
function accreditationLevel(
  platform: PlatformDeclaration,
  conditions: InteroperabilityVerdict["conditions"],
  at: string,
): InteroperabilityVerdict["accreditation"] {
  const four = conditions.S1.ok && conditions.S2.ok && conditions.S3.ok && conditions.S4.ok;
  if (!conditions.S2.ok || !conditions.S4.ok) return "none";
  if (!four) return "provisional";
  const months = platform.active_since === undefined ? 0 : monthsBetween(platform.active_since, at);
  if (months < 6) return "provisional";
  const audited = platform.audit?.independent === true;
  if (audited && months >= 18) return "certified";
  return "registered";
}

/**
 * Put two platform declarations against KRS-018 Theorem 1.
 *
 * `at` is the moment the accreditation is judged at, passed rather than read from the clock so the
 * verdict is the same whenever it is computed for the same inputs.
 */
export function checkInteroperability(
  a: PlatformDeclaration,
  b: PlatformDeclaration,
  options: { at: string },
): InteroperabilityVerdict {
  for (const [label, platform] of [["first", a], ["second", b]] as const) {
    asRecord(platform, `the ${label} platform declaration`);
    if (typeof platform.platform_id !== "string" || platform.platform_id.length === 0) {
      throw new PassportError(`the ${label} platform declaration has no platform_id`);
    }
    strings(platform.identity?.did_methods, `${platform.platform_id} did_methods`);
    strings(platform.identity?.credential_formats, `${platform.platform_id} credential_formats`);
    strings(platform.ontology?.concepts, `${platform.platform_id} ontology concepts`);
  }

  const gap = ontologyGap(a.ontology.concepts, b.ontology.concepts);
  const S1: ConditionRead =
    gap <= MAX_ONTOLOGY_GAP
      ? { ok: true, detail: `the ontological gap is ${gap.toFixed(3)}, within the ${MAX_ONTOLOGY_GAP} the paper admits` }
      : {
          ok: false,
          detail: `the ontological gap is ${gap.toFixed(3)}, above the ${MAX_ONTOLOGY_GAP} the paper admits: more than ${MAX_ONTOLOGY_GAP * 100}% of the concepts do not translate`,
        };

  const identityA = identityCondition(a);
  const identityB = identityCondition(b);
  const S2: ConditionRead = {
    ok: identityA.ok && identityB.ok,
    detail: [identityA.detail, identityB.detail].join("; "),
  };

  const privacyA = privacyCondition(a);
  const privacyB = privacyCondition(b);
  const S3: ConditionRead = { ok: privacyA.ok && privacyB.ok, detail: [privacyA.detail, privacyB.detail].join("; ") };

  const settlementA = settlementCondition(a);
  const settlementB = settlementCondition(b);
  const S4: ConditionRead = {
    ok: settlementA.ok && settlementB.ok,
    detail: [settlementA.detail, settlementB.detail].join("; "),
  };

  const conditions = { S1, S2, S3, S4 };
  const refusals = (["S1", "S2", "S3", "S4"] as const)
    .filter((name) => !conditions[name].ok)
    .map((name) => `${name}: ${conditions[name].detail}`);

  return {
    interop: refusals.length === 0,
    gap,
    conditions,
    accreditation: accreditationLevel(a, conditions, options.at),
    refusals,
  };
}

/**
 * Whether a platform that interoperates may issue the C2 to C4 claims that make a passport `Strong()`
 * (KRS-006 definition 3). An unaccredited platform cannot: `Strong()` needs an issuer independent of
 * the agent, and a platform that failed S2 or S4 is not one a verifier can stand on.
 */
export function canIssueIndependentClaims(verdict: InteroperabilityVerdict): boolean {
  return verdict.interop && verdict.accreditation !== "none";
}

/* -----------------------------------------------------------------------------------------------
 * KRS-036 - what crosses the boundary, and at what strength.
 * --------------------------------------------------------------------------------------------- */

/** A network's standing, as the equivalence coefficient needs it (KRS-036 §4.3.1). */
export interface NetworkStanding {
  /** The mean value of an operation on the network. */
  mean_operation_value: number;
  /** The mean reputation on the network. */
  mean_reputation: number;
}

/**
 * `rho(N_i, N_j) = (min(V_i,V_j)/max(V_i,V_j)) * (min(R_i,R_j)/max(R_i,R_j)) * DomainSim(N_i,N_j)`
 * (KRS-036 §4.3.1).
 *
 * A network with no operations or no reputation yields 0: the coefficient is a ratio of means, and a
 * mean of nothing is not a partner at full strength. Domain similarity is the caller's, since the
 * paper leaves it to the domains themselves.
 */
export function equivalenceCoefficient(a: NetworkStanding, b: NetworkStanding, domainSimilarity: number): number {
  if (!(domainSimilarity >= 0 && domainSimilarity <= 1)) {
    throw new PassportError(`domain similarity has to be between 0 and 1, got ${JSON.stringify(domainSimilarity)}`);
  }
  const ratio = (x: number, y: number): number => {
    if (!(x > 0) || !(y > 0)) return 0;
    return Math.min(x, y) / Math.max(x, y);
  };
  return ratio(a.mean_operation_value, b.mean_operation_value) * ratio(a.mean_reputation, b.mean_reputation) * domainSimilarity;
}

/** The three federation levels of KRS-036 §4.3.3, and none when the networks are not federated. */
export function federationTier(rho: number): "full" | "partial" | "observer" | "none" {
  if (!(rho > 0)) return "none";
  if (rho >= 0.8) return "full";
  if (rho >= 0.5) return "partial";
  return "observer";
}

/** What a tier lets cross (KRS-036 §4.3.3). */
export function tierCarries(tier: ReturnType<typeof federationTier>): { reputation: boolean; capabilities: boolean; history: boolean } {
  switch (tier) {
    case "full":
      return { reputation: true, capabilities: true, history: true };
    case "partial":
      return { reputation: true, capabilities: true, history: false };
    case "observer":
    case "none":
      return { reputation: false, capabilities: false, history: false };
  }
}

/**
 * `R_init(a, N_j) = min(R_fed(a), R_ceiling(N_j))` with `R_ceiling = mean + beta * sd`
 * (KRS-036 §4.4.1), which is the paper's trust-monotonicity theorem in code: a transferred score never
 * arrives stronger than the federation computed it, and never stronger than the receiving network's
 * own distribution allows.
 */
export function initialReputation(options: {
  federated: number;
  networkMean: number;
  networkSd: number;
  beta: number;
}): number {
  const { federated, networkMean, networkSd, beta } = options;
  for (const [name, value] of Object.entries({ federated, networkMean, networkSd, beta })) {
    if (typeof value !== "number" || !Number.isFinite(value)) {
      throw new PassportError(`${name} has to be a finite number, got ${JSON.stringify(value)}`);
    }
  }
  if (networkSd < 0) throw new PassportError(`a network's reputation spread cannot be negative, got ${networkSd}`);
  const ceiling = networkMean + beta * networkSd;
  return Math.min(federated, ceiling);
}
