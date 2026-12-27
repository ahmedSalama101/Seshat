// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * C7 read by a monitor that is not the agent.
 *
 * C7 is the layer of live operational data: availability, load, capacity, the SLA in force, maintenance
 * windows. As a passport field it is self-reported - the agent says how it is doing - and a number an
 * agent publishes about itself is worth exactly what the reader's trust in that agent is worth. The
 * point of an independent monitor is that the reading comes from a party with its own key, whose
 * observation a verifier can check without believing the agent.
 *
 * So this is an observation, not a field: signed by the monitor's DID, about one subject, over a stated
 * window, with the sample count it rests on. Three rules make it independent rather than decorative:
 *
 * - **the monitor is not the subject.** An observation whose issuer is the agent it describes is
 *   refused by name: an agent is not its own independent monitor, whatever key it signs with.
 * - **an observation has an age.** A reading from an hour ago is not a reading of now, and the caller
 *   says how old it accepts.
 * - **the numbers are checked against their own definitions.** Availability is a fraction of one, a
 *   p99 latency is a positive number of milliseconds, and a window starts before it ends - so a
 *   reading that cannot be true is refused before it is compared with anything.
 */

import { createPrivateKey, createPublicKey, randomUUID, sign as cryptoSign, verify as cryptoVerify } from "node:crypto";
import type { C7LiveOperational } from "./types.js";
import { issuerBinding } from "./signer-binding.js";

export const C7_OBSERVATION_TYP = "seshat-c7-observation+jwt";

export interface C7ObservationClaims {
  /** The monitor that observed. */
  iss: string;
  /** The agent observed. */
  subject: string;
  /** When the monitor took the reading. */
  observed_at: string;
  /** The period the reading covers. */
  window: { from: string; to: string };
  /** The fraction of successful requests, 0 to 1. */
  availability: number;
  latency_p99_ms: number;
  /** How many requests the numbers rest on. */
  sample_count: number;
  /** The name of the method, so a reader knows what it is comparing with. */
  method: string;
  /** Restrictions the monitor observed, when it saw any. */
  temporary_restrictions?: string[];
  jti: string;
}

export interface ObserveC7Options {
  monitorDid: string;
  subjectDid: string;
  window: { from: Date; to: Date };
  availability: number;
  latencyP99Ms: number;
  sampleCount: number;
  method: string;
  temporaryRestrictions?: string[];
  key: { keyId: string; privateKeyJwk: Record<string, unknown> };
  now: Date;
}

/** Sign an observation about one agent. */
export function observeC7(options: ObserveC7Options): string {
  if (options.monitorDid === options.subjectDid) {
    throw new Error(`${options.monitorDid} cannot be its own independent monitor`);
  }
  if (!(options.availability >= 0 && options.availability <= 1)) throw new Error("availability is a fraction from 0 to 1");
  if (!(options.latencyP99Ms > 0)) throw new Error("a p99 latency is a positive number of milliseconds");
  if (!Number.isInteger(options.sampleCount) || options.sampleCount < 0) throw new Error("a sample count is a whole number, and cannot be negative");
  if (options.window.from.getTime() > options.window.to.getTime()) throw new Error("a window starts before it ends");
  if (typeof options.method !== "string" || options.method.trim() === "") throw new Error("an observation names the method that produced it");
  const claims: C7ObservationClaims = {
    iss: options.monitorDid,
    subject: options.subjectDid,
    observed_at: options.now.toISOString(),
    window: { from: options.window.from.toISOString(), to: options.window.to.toISOString() },
    availability: options.availability,
    latency_p99_ms: options.latencyP99Ms,
    sample_count: options.sampleCount,
    method: options.method,
    ...(options.temporaryRestrictions !== undefined ? { temporary_restrictions: options.temporaryRestrictions } : {}),
    jti: randomUUID(),
  };
  const header = Buffer.from(JSON.stringify({ alg: "EdDSA", typ: C7_OBSERVATION_TYP, kid: `${options.monitorDid}#${options.key.keyId}` })).toString("base64url");
  const payload = Buffer.from(JSON.stringify(claims)).toString("base64url");
  const signature = cryptoSign(null, Buffer.from(`${header}.${payload}`, "utf8"), createPrivateKey({ key: options.key.privateKeyJwk as never, format: "jwk" }));
  return `${header}.${payload}.${signature.toString("base64url")}`;
}

export interface ReadC7Options {
  resolveKey: (kid: string) => Record<string, unknown> | null;
  subjectDid: string;
  now: Date;
  /** How old an observation may be, in seconds. Defaults to 300. */
  maxAgeSeconds?: number;
  /** The monitors this reader accepts. Empty means any monitor but the subject itself. */
  acceptMonitors?: string[];
}

export interface C7Reading {
  valid: boolean;
  claims: C7ObservationClaims | null;
  /** The layer the observation fills, when it is usable. */
  layer: C7LiveOperational | null;
  errors: string[];
}

/** Read an observation as a C7 reading, or refuse it with the reason. */
export function readC7(compact: string, options: ReadC7Options): C7Reading {
  const errors: string[] = [];
  const parts = compact.split(".");
  if (parts.length !== 3) return { valid: false, claims: null, layer: null, errors: ["a C7 observation is a compact JWS with three parts"] };
  let header: { alg?: unknown; typ?: unknown; kid?: unknown };
  let claims: C7ObservationClaims;
  try {
    header = JSON.parse(Buffer.from(parts[0] as string, "base64url").toString("utf8")) as typeof header;
    claims = JSON.parse(Buffer.from(parts[1] as string, "base64url").toString("utf8")) as C7ObservationClaims;
  } catch {
    return { valid: false, claims: null, layer: null, errors: ["an observation's header or payload is not JSON"] };
  }
  if (header.typ !== C7_OBSERVATION_TYP) errors.push(`the object is typed ${JSON.stringify(header.typ)} rather than ${C7_OBSERVATION_TYP}`);
  if (header.alg !== "EdDSA") errors.push(`the observation is signed with ${JSON.stringify(header.alg)} rather than EdDSA`);
  const key = typeof header.kid === "string" ? options.resolveKey(header.kid) : null;
  const unbound = issuerBinding(header.kid, (claims as { iss?: unknown }).iss);
  if (unbound !== null) errors.push(unbound);
  if (key === null) {
    errors.push(`no key is held for ${JSON.stringify(header.kid)}`);
  } else {
    let verified = false;
    try {
      verified = cryptoVerify(null, Buffer.from(`${parts[0]}.${parts[1]}`, "utf8"), createPublicKey({ key: key as never, format: "jwk" }), Buffer.from(parts[2] as string, "base64url"));
    } catch (error) {
      errors.push(`the observation could not be checked: ${(error as Error).message}`);
    }
    if (!verified) errors.push("the observation's signature does not verify");
  }

  // Independence: the party that observed is not the party observed.
  if (claims.iss === claims.subject) errors.push(`${claims.iss} is the agent it describes, so this is not an independent reading`);
  if (claims.subject !== options.subjectDid) errors.push(`the observation is about ${claims.subject}, not ${options.subjectDid}`);
  if (options.acceptMonitors !== undefined && options.acceptMonitors.length > 0 && !options.acceptMonitors.includes(claims.iss)) {
    errors.push(`the observation was made by ${claims.iss}, which this reader does not accept`);
  }

  // The numbers, against their own definitions.
  if (!(claims.availability >= 0 && claims.availability <= 1)) errors.push("availability is not a fraction from 0 to 1");
  if (!(claims.latency_p99_ms > 0)) errors.push("the p99 latency is not a positive number of milliseconds");
  if (!Number.isInteger(claims.sample_count) || claims.sample_count < 0) errors.push("the sample count is not a whole number");
  const from = Date.parse(claims.window?.from ?? "");
  const to = Date.parse(claims.window?.to ?? "");
  if (Number.isNaN(from) || Number.isNaN(to)) errors.push("the window is not a pair of times");
  else if (from > to) errors.push("the window starts after it ends");

  // Age: a reading from an hour ago is not a reading of now.
  const observedAt = Date.parse(claims.observed_at);
  const maxAge = options.maxAgeSeconds ?? 300;
  if (Number.isNaN(observedAt)) {
    errors.push("the observation carries no readable time");
  } else {
    const age = Math.floor(options.now.getTime() / 1000) - Math.floor(observedAt / 1000);
    if (age > maxAge) errors.push(`the observation is ${age}s old and this reader accepts ${maxAge}s`);
  }

  if (errors.length > 0) return { valid: false, claims, layer: null, errors };
  const layer: C7LiveOperational = {
    timestamp: claims.observed_at,
    availability: claims.availability,
    current_load: claims.sample_count,
    available_capacity: claims.availability,
    current_sla: { availability_target: claims.availability, latency_p99_ms: claims.latency_p99_ms, quality_floor: 0 },
    temporary_restrictions: claims.temporary_restrictions ?? [],
    maintenance_windows: [],
    routing_hints: { preferred_domains: [], current_specializations: [], collaboration_openness: 0 },
  };
  return { valid: true, claims, layer, errors: [] };
}
