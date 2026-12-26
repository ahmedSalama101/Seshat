// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Temporal Expertise Decay: a published scheme, and a signed attestation a stranger can recompute (R-084).
 *
 * KRS-024 §6.4 says TED scores are stored as signed attestations, "enabling any recruiter to verify
 * status without accessing proprietary records". That sentence is the whole design: an attestation is
 * worth something only if a party who holds nothing but the attestation and the scheme can arrive at the
 * same number. So this module publishes the scheme the way the paper prints it - a decay rate per domain
 * - and an attestation carries the inputs, not just the answer, so `verifyTedAttestation` recomputes the
 * score and refuses one whose figure does not follow from its own inputs.
 *
 * **The formula is the paper's** (KRS-024 §3.1):
 *
 *     E(d, t) = E0 * exp(-lambda_d * inactiveMonths) * (1 + R * ln(1 + activeMonths / tau))
 *
 * and its bounded-recovery theorem (§5.2) says that recovery above `E0` requires a formal TED Refresh
 * rather than renewed engagement. This build takes the corollary literally and clamps at `E0` unless the
 * attestation says a refresh happened, so an attestation cannot claim grade inflation through activity
 * alone.
 *
 * **What a reference issuer proves.** That the path exists: a scheme anyone can read, attestations that
 * carry their own inputs, and a verifier that recomputes instead of trusting. It does not prove that any
 * scheme has been adopted, and the decay rates are the paper's table rather than anything this repository
 * measured.
 */

import { CompactSign, compactVerify } from "jose";
import { canonicalize } from "./canonical.js";
import { PassportError } from "./issue.js";

/** The JWS type a TED attestation carries. */
export const TED_ATTESTATION_TYP = "seshat-ted-attestation+jws";

export interface TedScheme {
  /** The scheme's own id, so an attestation names the scheme it was issued under. */
  scheme_id: string;
  version: string;
  /** When the issuer published it. */
  published_at: string;
  /** `lambda_d` per domain, in months^-1, as KRS-024 §4 prints them. */
  domains: Record<string, number>;
}

/**
 * The paper's calibration table, carried as a scheme a verifier can hold.
 *
 * These are KRS-024 §4's numbers, not measurements of anything here: the half-life column in the paper
 * is `ln 2 / lambda` for each of them.
 */
export const TED_SCHEME_V1: TedScheme = {
  scheme_id: "seshat-ted",
  version: "1.0",
  published_at: "2026-12-24T00:00:00.000Z",
  domains: {
    "ai-ml": 0.083,
    "full-stack-development": 0.06,
    "digital-marketing": 0.05,
    "ux-ui-design": 0.04,
    "research-analysis": 0.03,
    "software-architecture": 0.028,
    "legal-compliance": 0.025,
    "strategic-management": 0.02,
  },
};

export interface ExpertiseInputs {
  /** The last verified expertise in the domain, in (0, 1]. */
  last_verified: number;
  /** The domain, which picks the decay rate from the scheme. */
  domain: string;
  /** Months since the last active engagement. */
  inactive_months: number;
  /** Months of active engagement since. */
  active_months: number;
  /** The agent's recovery coefficient, in [0, 1]. */
  recovery: number;
  /** The recovery saturation constant, in months. */
  tau_months: number;
  /** Whether a formal TED Refresh happened, which is the only way to exceed the last verified score. */
  refreshed?: boolean;
}

/**
 * The expertise the paper's formula gives for these inputs.
 *
 * Clamped at `last_verified` unless a refresh is declared, per the bounded-recovery theorem's corollary:
 * renewed engagement arrests decay, and only a formal refresh lifts the ceiling.
 */
export function expertiseAt(inputs: ExpertiseInputs, scheme: TedScheme = TED_SCHEME_V1): number {
  const lambda = scheme.domains[inputs.domain];
  if (lambda === undefined) {
    throw new PassportError(
      `${JSON.stringify(inputs.domain)} is not a domain in ${scheme.scheme_id} ${scheme.version}: a decay rate the scheme does not publish cannot be applied`,
    );
  }
  if (!(inputs.last_verified > 0 && inputs.last_verified <= 1)) {
    throw new PassportError(`last_verified has to be in (0, 1], got ${JSON.stringify(inputs.last_verified)}`);
  }
  if (!(inputs.inactive_months >= 0) || !Number.isFinite(inputs.inactive_months)) {
    throw new PassportError(`inactive_months has to be at least 0, got ${JSON.stringify(inputs.inactive_months)}`);
  }
  if (!(inputs.active_months >= 0) || !Number.isFinite(inputs.active_months)) {
    throw new PassportError(`active_months has to be at least 0, got ${JSON.stringify(inputs.active_months)}`);
  }
  if (!(inputs.recovery >= 0 && inputs.recovery <= 1)) {
    throw new PassportError(`recovery has to be in [0, 1], got ${JSON.stringify(inputs.recovery)}`);
  }
  if (!(inputs.tau_months > 0)) {
    throw new PassportError(`tau_months has to be above 0, got ${JSON.stringify(inputs.tau_months)}`);
  }
  const decayed = inputs.last_verified * Math.exp(-lambda * inputs.inactive_months);
  const recovered = decayed * (1 + inputs.recovery * Math.log(1 + inputs.active_months / inputs.tau_months));
  const score = inputs.refreshed === true ? recovered : Math.min(recovered, inputs.last_verified);
  return Math.min(1, Math.max(0, score));
}

export interface TedAttestationClaims {
  /** The issuer's DID. */
  iss: string;
  /** The agent the attestation is about. */
  sub: string;
  /** When it was issued, RFC 3339. */
  iat: string;
  /** The scheme it was issued under, so a verifier knows which decay table to use. */
  scheme_id: string;
  scheme_version: string;
  /** The domain. */
  domain: string;
  /** The inputs, carried so the score can be recomputed rather than trusted. */
  inputs: ExpertiseInputs;
  /** The score the issuer computed. A verifier recomputes it and compares. */
  score: number;
}

export interface IssueTedAttestationOptions {
  subject: string;
  domain: string;
  inputs: Omit<ExpertiseInputs, "domain">;
  signer: { did: string; keyId: string; privateKeyJwk: Record<string, unknown> };
  now: Date;
  scheme?: TedScheme;
}

/** Build and sign a TED attestation, carrying the inputs its score came from. */
export async function issueTedAttestation(options: IssueTedAttestationOptions): Promise<string> {
  const scheme = options.scheme ?? TED_SCHEME_V1;
  const inputs: ExpertiseInputs = { ...options.inputs, domain: options.domain };
  const score = expertiseAt(inputs, scheme);
  const claims: TedAttestationClaims = {
    iss: options.signer.did,
    sub: options.subject,
    iat: options.now.toISOString(),
    scheme_id: scheme.scheme_id,
    scheme_version: scheme.version,
    domain: options.domain,
    inputs,
    score,
  };
  return await new CompactSign(new TextEncoder().encode(canonicalize(claims)))
    .setProtectedHeader({ alg: "EdDSA", typ: TED_ATTESTATION_TYP, kid: options.signer.keyId })
    .sign(options.signer.privateKeyJwk);
}

export interface TedVerdict {
  valid: boolean;
  /** The score the attestation states. */
  claimed: number | null;
  /** The score its own inputs produce. */
  recomputed: number | null;
  checks: { id: string; status: "pass" | "fail"; detail: string }[];
  claims: TedAttestationClaims | null;
}

/**
 * Check an attestation: its signature, its scheme, and above all whether its number follows from its own
 * inputs. A TED score a verifier cannot recompute is a number with a signature on it, which is worse than
 * no number, because it looks checked.
 */
export async function verifyTedAttestation(
  attestation: string,
  options: { publicKeyJwk: Record<string, unknown>; scheme?: TedScheme; now: Date; maxAgeSeconds?: number },
): Promise<TedVerdict> {
  const scheme = options.scheme ?? TED_SCHEME_V1;
  const checks: TedVerdict["checks"] = [];
  let claims: TedAttestationClaims;
  try {
    const { payload, protectedHeader } = await compactVerify(attestation, options.publicKeyJwk, { algorithms: ["EdDSA"] });
    if (protectedHeader.typ !== TED_ATTESTATION_TYP) {
      return {
        valid: false,
        claimed: null,
        recomputed: null,
        checks: [{ id: "type", status: "fail", detail: `the attestation's type is ${JSON.stringify(protectedHeader.typ)}, not ${TED_ATTESTATION_TYP}` }],
        claims: null,
      };
    }
    claims = JSON.parse(new TextDecoder().decode(payload)) as TedAttestationClaims;
    checks.push({ id: "signature", status: "pass", detail: `signed by ${protectedHeader.kid ?? "an unnamed key"}` });
  } catch (error) {
    return {
      valid: false,
      claimed: null,
      recomputed: null,
      checks: [{ id: "signature", status: "fail", detail: `the attestation did not verify: ${error instanceof Error ? error.message : String(error)}` }],
      claims: null,
    };
  }

  if (claims.scheme_id !== scheme.scheme_id || claims.scheme_version !== scheme.version) {
    checks.push({
      id: "scheme",
      status: "fail",
      detail: `the attestation was issued under ${claims.scheme_id} ${claims.scheme_version}, and this verifier holds ${scheme.scheme_id} ${scheme.version}`,
    });
  } else {
    checks.push({ id: "scheme", status: "pass", detail: `issued under ${scheme.scheme_id} ${scheme.version}` });
  }

  let recomputed: number | null = null;
  try {
    recomputed = expertiseAt(claims.inputs, scheme);
  } catch (error) {
    checks.push({ id: "recompute", status: "fail", detail: error instanceof Error ? error.message : String(error) });
  }
  if (recomputed !== null) {
    const matches = Math.abs(recomputed - claims.score) < 1e-9;
    checks.push({
      id: "recompute",
      status: matches ? "pass" : "fail",
      detail: matches
        ? `the score ${claims.score} follows from the inputs the attestation carries`
        : `the attestation states ${claims.score} and its own inputs give ${recomputed}: the number does not follow from the evidence`,
    });
  }

  if (options.maxAgeSeconds !== undefined) {
    const issuedAt = Date.parse(claims.iat);
    if (Number.isNaN(issuedAt)) {
      checks.push({ id: "freshness", status: "fail", detail: `the attestation's iat is not a readable instant: ${JSON.stringify(claims.iat)}` });
    } else {
      const ageSeconds = Math.round((options.now.getTime() - issuedAt) / 1000);
      const fresh = ageSeconds <= options.maxAgeSeconds;
      checks.push({
        id: "freshness",
        status: fresh ? "pass" : "fail",
        detail: fresh
          ? `issued ${ageSeconds}s ago, within ${options.maxAgeSeconds}s`
          : `issued ${ageSeconds}s ago, beyond the ${options.maxAgeSeconds}s this verifier accepts`,
      });
    }
  }

  return {
    valid: checks.every((check) => check.status === "pass"),
    claimed: claims.score,
    recomputed,
    checks,
    claims,
  };
}
