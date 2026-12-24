// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * What verification still does when the world is on fire (R-097).
 *
 * R-097 says OAP verification is a P0 service that is never stopped, including in catastrophic
 * degradation. Half of that is a promise an operator makes and this repository cannot keep; the other
 * half is a design property, and it is the half worth building: verification must not *need* a service
 * to answer, and when it is running on stale or absent inputs it must say so rather than answering the
 * same way it would with everything to hand.
 *
 * The protocol's own guarantee is that a verifier holding a passport and the pinned material can check
 * signatures, structure, expiry and consistency with nothing running anywhere. What it cannot do without
 * a service is establish that nothing was revoked since it last looked - so the crisis mode has one job:
 * name the checks that could not run, and refuse to let a degraded answer read like a complete one.
 *
 * **Two modes and one refusal, no more.** `full` when the registry answered. `degraded` when it did not
 * and the pinned revocation evidence is still inside the freshness bound the caller set: verification
 * continues, and the verdict says the revocation check is as of a stated instant. `refused` when the
 * pinned evidence is older than that bound: revocation cannot be established, so the answer is no, with
 * the reason and the age. A verifier that treated stale evidence as fresh would be the thing that makes
 * "never stopped" mean "never correct".
 */

import { PassportError } from "./issue.js";

/** What verification can do with no service at all, and it is not nothing. */
export const P0_OFFLINE_GUARANTEES = [
  "every signature in the passport is checked against the keys the passport carries",
  "the layer payloads are checked against the schema for their layer",
  "every expiry and every freshness bound the passport states is checked",
  "the passport hash is recomputed and compared",
  "consistency across layers is checked: a credential cannot predate the identity it belongs to",
] as const;

/** What needs a service, and is therefore what a crisis mode has to account for. */
export const P0_SERVICE_DEPENDENT = [
  "whether a credential was revoked after the verifier last looked",
  "a registry record for a DID the passport does not carry a card for",
  "a trust list the verifier has not pinned",
] as const;

export type VerificationMode = "full" | "degraded" | "refused";

export interface DegradationInput {
  /** Whether the registry answered at all. */
  registryReachable: boolean;
  /** The instant of the revocation evidence the verifier holds, or null when it holds none. */
  revocationAsOf: string | null;
  /** How old that evidence may be before it stops being evidence. */
  maxRevocationAgeSeconds: number;
  /** The moment the verification is judged at. */
  now: Date;
}

export interface DegradationPlan {
  mode: VerificationMode;
  /** Whether a verdict may be issued at all in this mode. */
  usable: boolean;
  /** How old the revocation evidence is, in seconds, or null when there is none. */
  revocationAgeSeconds: number | null;
  /** The checks that still ran, by name. */
  ran: string[];
  /** The checks that could not, with the reason. */
  skipped: { check: string; why: string }[];
  /** One sentence a caller can put in front of a person. */
  headline: string;
}

/**
 * Decide what a verifier can honestly do from what it has.
 *
 * The bound is the caller's, because how stale a revocation check may be is a policy and not a fact.
 */
export function degradationPlan(input: DegradationInput): DegradationPlan {
  if (typeof input.maxRevocationAgeSeconds !== "number" || !Number.isFinite(input.maxRevocationAgeSeconds) || input.maxRevocationAgeSeconds < 0) {
    throw new PassportError(
      `a freshness bound for revocation evidence is a number of seconds, got ${JSON.stringify(input.maxRevocationAgeSeconds)}`,
    );
  }
  if (Number.isNaN(input.now.getTime())) {
    throw new PassportError("the moment a degradation plan is judged at has to be a readable time");
  }
  const ran = [...P0_OFFLINE_GUARANTEES];

  if (input.registryReachable) {
    return {
      mode: "full",
      usable: true,
      revocationAgeSeconds: 0,
      ran: [...ran, "revocation was checked against the registry"],
      skipped: [],
      headline: "FULL — every check ran, including the revocation check against a reachable registry",
    };
  }

  if (input.revocationAsOf === null) {
    return {
      mode: "refused",
      usable: false,
      revocationAgeSeconds: null,
      ran,
      skipped: [{ check: "revocation", why: "the registry is unreachable and no revocation evidence is pinned, so nothing can be said about it" }],
      headline:
        "REFUSED — the registry is unreachable and no revocation evidence is held: signatures and structure can be checked, but a passport whose revocation status is unknown is not verified",
    };
  }

  const asOf = Date.parse(input.revocationAsOf);
  if (Number.isNaN(asOf)) {
    throw new PassportError(`pinned revocation evidence has to carry an RFC 3339 instant, got ${JSON.stringify(input.revocationAsOf)}`);
  }
  const ageSeconds = Math.max(0, Math.round((input.now.getTime() - asOf) / 1000));
  if (ageSeconds > input.maxRevocationAgeSeconds) {
    return {
      mode: "refused",
      usable: false,
      revocationAgeSeconds: ageSeconds,
      ran,
      skipped: [
        {
          check: "revocation",
          why: `the pinned evidence is ${ageSeconds}s old and the bound is ${input.maxRevocationAgeSeconds}s: revocation cannot be established`,
        },
      ],
      headline: `REFUSED — the registry is unreachable and the revocation evidence is ${ageSeconds}s old, beyond the ${input.maxRevocationAgeSeconds}s bound`,
    };
  }

  return {
    mode: "degraded",
    usable: true,
    revocationAgeSeconds: ageSeconds,
    ran,
    skipped: [
      {
        check: "revocation-freshness",
        why: `the registry is unreachable: revocation is as of ${input.revocationAsOf}, ${ageSeconds}s old and within the ${input.maxRevocationAgeSeconds}s bound`,
      },
    ],
    headline: `DEGRADED — every offline check ran; revocation is as of ${input.revocationAsOf}, ${ageSeconds}s old, and the registry did not answer`,
  };
}
