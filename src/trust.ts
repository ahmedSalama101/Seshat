// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The Trust Certificate (SPEC §12.15): C4's signed claim about an agent's trust, and the rules a
 * verifier can hold it to.
 *
 * R-080 asks C4 to carry `⟨aid, T_composite, CI, HistHash, Issuer, t_iss, TTL, σ_S⟩` "whose signature
 * the passport verifies, archiving the previous certificate". Three of those parts are rules, not
 * fields, and they are the ones this module enforces: the signature verifies against a key the
 * verifier can resolve; the TTL has not run out; and the certificate is about the agent whose passport
 * carries it. The rest - the composite score, the confidence interval, the history hash - are carried
 * and not verified, because no rule in the papers says what would make one of them wrong, and saying so
 * plainly is better than implying a check that does not exist.
 *
 * **Archiving.** A certificate names the hash of the one it replaces, so the series is a chain: a
 * verifier holding the earlier certificate can see that the new one follows it, and a certificate that
 * names a predecessor nobody has is a series with a gap, which is reported rather than hidden.
 *
 * The boundary this module keeps is the same one every other credential here keeps: a certificate from
 * an issuer the verifier cannot resolve a key for establishes nothing, and the reading says which
 * issuer it could not resolve rather than quietly counting it.
 */

import { CompactSign, compactVerify } from "jose";
import { canonicalize } from "./canonical.js";
import { isDidSeshat, parseKeyId, publicJwkFromMultibase } from "./didseshat.js";
import { findKey } from "./identity.js";
import { PassportError } from "./issue.js";
import type { C1CoreIdentity } from "./types.js";

/** The certificate's `typ`, so a JWS for something else cannot be passed off as one. */
export const TRUST_CERTIFICATE_TYP = "seshat-trust-certificate+jws";

/**
 * What a Trust Certificate says, in the papers' terms.
 *
 * `σ_S` is the JWS signature itself rather than a field, and `prev` is this protocol's addition: it is
 * how "archiving the previous certificate" becomes something a verifier can check instead of something
 * an issuer promises.
 */
export interface TrustCertificateClaims {
  /** The agent the certificate is about (`aid` in the paper). */
  aid: string;
  /** The composite trust score, 0 to 1. */
  t_composite: string;
  /** The confidence interval around it, as the paper defines the pair. */
  ci: { low: string; high: string };
  /** A hash over the history the score was computed from, so the score can be tied to a record. */
  hist_hash: string;
  /** The issuer of the certificate: the trust signer the paper names. */
  iss: string;
  /** When it was issued, RFC 3339 with an offset (`t_iss`). */
  iat: string;
  /** How long it is good for, in seconds (`TTL`). */
  ttl_seconds: number;
  /** The hash of the certificate this one replaces, or null for the first in the series. */
  prev: string | null;
}

const ALLOWED_MEMBERS = new Set(["aid", "t_composite", "ci", "hist_hash", "iss", "iat", "ttl_seconds", "prev"]);
const ISO_DATETIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/;
const UNIT = /^(?:0(?:\.\d{1,6})?|1(?:\.0{1,6})?)$/;

/** Problems with a certificate's claims, as a list. Empty means it is well formed. */
export function validateTrustCertificateClaim(claim: unknown): string[] {
  const issues: string[] = [];
  if (claim === null || typeof claim !== "object" || Array.isArray(claim)) return ["the certificate must be an object"];
  const c = claim as Record<string, unknown>;
  if (!isDidSeshat(c.aid)) issues.push("aid must be the agent's did:seshat identifier");
  if (!isDidSeshat(c.iss)) issues.push("iss must be the certificate issuer's did:seshat identifier");
  if (typeof c.t_composite !== "string" || !UNIT.test(c.t_composite)) {
    issues.push("t_composite must be a decimal string between 0 and 1");
  }
  const ci = c.ci;
  if (ci === null || typeof ci !== "object" || Array.isArray(ci)) {
    issues.push("ci must be an object with low and high");
  } else {
    const pair = ci as Record<string, unknown>;
    for (const key of ["low", "high"]) {
      if (typeof pair[key] !== "string" || !UNIT.test(pair[key] as string)) {
        issues.push(`ci.${key} must be a decimal string between 0 and 1`);
      }
    }
    if (typeof pair.low === "string" && typeof pair.high === "string" && Number(pair.low) > Number(pair.high)) {
      issues.push("ci.low must not be above ci.high");
    }
  }
  if (typeof c.hist_hash !== "string" || c.hist_hash.length === 0) issues.push("hist_hash must be a non-empty string");
  if (typeof c.iat !== "string" || !ISO_DATETIME.test(c.iat)) issues.push("iat must be an RFC 3339 timestamp with an offset");
  if (!Number.isSafeInteger(c.ttl_seconds) || (c.ttl_seconds as number) <= 0) {
    issues.push("ttl_seconds must be a positive whole number of seconds");
  }
  if (c.prev !== null && typeof c.prev !== "string") issues.push("prev must be a hash or null");
  for (const key of Object.keys(c)) {
    if (!ALLOWED_MEMBERS.has(key)) {
      issues.push(`${key} is not a member of a trust certificate: the paper names its parts, and a certificate that says more is another object`);
    }
  }
  return issues;
}

/** Read a certificate out of a compact JWS without verifying it. Throws on anything that is not one. */
export function decodeTrustCertificate(jws: string): { claim: TrustCertificateClaims; header: Record<string, unknown> } {
  if (typeof jws !== "string") throw new PassportError("the trust certificate must be a compact JWS");
  let header: Record<string, unknown>;
  let claim: unknown;
  try {
    header = JSON.parse(Buffer.from(jws.split(".")[0] as string, "base64url").toString("utf8")) as Record<string, unknown>;
    claim = JSON.parse(Buffer.from(jws.split(".")[1] as string, "base64url").toString("utf8"));
  } catch {
    throw new PassportError("the trust certificate is not a compact JWS");
  }
  const issues = validateTrustCertificateClaim(claim);
  if (issues.length > 0) throw new PassportError("the trust certificate is malformed", issues);
  return { claim: claim as TrustCertificateClaims, header };
}

export interface IssueTrustCertificateOptions {
  issuer: { did: string; keyId: string; privateKeyJwk: Record<string, unknown> };
  aid: string;
  t_composite: string;
  ci: { low: string; high: string };
  hist_hash: string;
  ttlSeconds: number;
  now: Date;
  /** The hash of the certificate this replaces, when there is one. */
  prev?: string | null;
}

/** Sign a certificate, the way a trust signer does. */
export async function issueTrustCertificate(options: IssueTrustCertificateOptions): Promise<string> {
  const claim: TrustCertificateClaims = {
    aid: options.aid,
    t_composite: options.t_composite,
    ci: options.ci,
    hist_hash: options.hist_hash,
    iss: options.issuer.did,
    iat: options.now.toISOString(),
    ttl_seconds: options.ttlSeconds,
    prev: options.prev ?? null,
  };
  const issues = validateTrustCertificateClaim(claim);
  if (issues.length > 0) throw new PassportError("the trust certificate cannot be issued", issues);
  return await new CompactSign(new TextEncoder().encode(canonicalize(claim)))
    .setProtectedHeader({ alg: "EdDSA", typ: TRUST_CERTIFICATE_TYP, kid: options.issuer.keyId })
    .sign(options.issuer.privateKeyJwk);
}

export interface CheckResult {
  id: string;
  status: "pass" | "fail" | "skipped";
  detail: string;
}

export interface TrustCertificateReading {
  status: "pass" | "fail" | "skipped";
  checks: CheckResult[];
  errors: string[];
  /** The claims as read, when they could be read. */
  claim: TrustCertificateClaims | null;
  /** When the certificate stops being good, as an ISO instant. */
  expires_at: string | null;
}

export interface VerifyTrustCertificateOptions {
  /** The certificate as it travels in C4: `{ jws }`. */
  certificate: unknown;
  /** The agent whose passport carries it. */
  subject: string;
  /** Cards for the issuers this verifier accepts, by DID. */
  issuerCards?: Record<string, string>;
  /**
   * The certificate this verifier already holds for the agent, when it has one. A new certificate that
   * does not name it is a series with a gap, and the reading says so.
   */
  previous?: string | null;
  now: Date;
}

/**
 * Read a trust certificate and say what was checked.
 *
 * The three rules the paper states are enforced: the signature resolves and verifies, the TTL has not
 * run out, and the certificate is about this agent. Everything else is reported as carried and not
 * verified, in those words, so nobody reads the verdict as more than it is.
 */
export async function verifyTrustCertificate(options: VerifyTrustCertificateOptions): Promise<TrustCertificateReading> {
  const checks: CheckResult[] = [];
  const errors: string[] = [];
  const reading: TrustCertificateReading = { status: "skipped", checks, errors, claim: null, expires_at: null };
  const fail = (detail: string) => {
    checks.push({ id: "trust-certificate", status: "fail", detail });
    errors.push(`trust-certificate: ${detail}`);
    reading.status = "fail";
  };
  const carried = options.certificate;
  if (carried === undefined) {
    checks.push({ id: "trust-certificate", status: "skipped", detail: "C4 carries no trust certificate" });
    return reading;
  }
  const jws = carried !== null && typeof carried === "object" ? (carried as { jws?: unknown }).jws : undefined;
  if (typeof jws !== "string") {
    fail("the certificate must travel as { jws }");
    return reading;
  }
  let decoded: ReturnType<typeof decodeTrustCertificate>;
  try {
    decoded = decodeTrustCertificate(jws);
  } catch (error) {
    fail(error instanceof Error ? error.message : "the certificate could not be read");
    return reading;
  }
  const { claim, header } = decoded;
  reading.claim = claim;
  if (header.typ !== TRUST_CERTIFICATE_TYP) {
    fail(`the credential is a ${JSON.stringify(header.typ)}, not a ${TRUST_CERTIFICATE_TYP}`);
    return reading;
  }
  if (claim.aid !== options.subject) {
    fail(`the certificate is about ${claim.aid}, and this passport is ${options.subject}: a certificate for another agent is not evidence about this one`);
    return reading;
  }
  const expires = Date.parse(claim.iat) + claim.ttl_seconds * 1000;
  reading.expires_at = new Date(expires).toISOString();
  if (expires <= options.now.getTime()) {
    fail(`the certificate lapsed at ${reading.expires_at}`);
    return reading;
  }
  const cards = options.issuerCards ?? {};
  const card = cards[claim.iss];
  if (card === undefined) {
    fail(`${claim.iss} issued this certificate, and this verifier holds no card for it`);
    return reading;
  }
  let parsed: { did: string; fragment: string };
  try {
    parsed = parseKeyId(typeof header.kid === "string" ? header.kid : "");
  } catch (error) {
    fail(`the certificate's kid is unreadable: ${error instanceof Error ? error.message : "?"}`);
    return reading;
  }
  if (parsed.did !== claim.iss) {
    fail("the certificate names a key of another DID");
    return reading;
  }
  const payload = cardPayload(card);
  const key = payload === null ? null : findKey(payload, parsed.fragment, { at: new Date(claim.iat) });
  if (!key) {
    fail(`${parsed.fragment} is not a key ${claim.iss} held at ${claim.iat}`);
    return reading;
  }
  try {
    await compactVerify(jws, publicJwkFromMultibase(key.public_key_multibase), { algorithms: ["EdDSA"] });
  } catch {
    fail(`the certificate does not verify against ${claim.iss}'s key`);
    return reading;
  }
  if (options.previous !== undefined && options.previous !== null && claim.prev !== options.previous) {
    fail(`the certificate names the predecessor ${JSON.stringify(claim.prev)}, and the one this verifier holds is ${options.previous}: the series has a gap`);
    return reading;
  }
  checks.push({
    id: "trust-certificate",
    status: "pass",
    detail: `${claim.iss} certifies ${claim.aid} at ${claim.t_composite} (${claim.ci.low}-${claim.ci.high}) until ${reading.expires_at}; the score, the interval and the history hash are carried and not verified here`,
  });
  reading.status = "pass";
  return reading;
}

/** The C1 payload inside a card. */
function cardPayload(card: string): C1CoreIdentity | null {
  try {
    const body = JSON.parse(Buffer.from(card.split(".")[1] as string, "base64url").toString("utf8")) as { layer?: unknown };
    return (body.layer ?? null) as C1CoreIdentity | null;
  } catch {
    return null;
  }
}
