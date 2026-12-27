// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A person's agreement, as an object rather than a flag.
 *
 * Every protocol that asks a person to approve something ends up with a boolean somewhere: a row in a
 * table, a field on a token, a checkbox. A boolean cannot say what was agreed to. It is reusable for
 * any other request, it cannot be shown to a third party, and when the question is "did this person
 * agree to this transfer of this amount to this account" the answer it gives is "someone clicked yes
 * at some point".
 *
 * So consent here is a signed object, made by the person's own key, and it is bound to the request by
 * the request's hash. The claims carry:
 *
 * - who agreed (`iss`, the person's DID) and who may act on it (`sub`, the agent);
 * - the hash of the exact request, so the same consent cannot be presented for a different amount, a
 *   different recipient or a different action;
 * - what the person was shown, so a reader can see the question as well as the answer;
 * - a window and a `jti`, so it expires and cannot be replayed as a second agreement.
 *
 * The hash is over the request in RFC 8785 canonical form, so two serialisations of the same request
 * are the same request, and any change to a value is a different hash.
 */

import { randomUUID } from "node:crypto";
import { createPrivateKey, createPublicKey, sign as cryptoSign, verify as cryptoVerify } from "node:crypto";
import { canonicalize } from "./canonical.js";
import { createHash } from "node:crypto";
import { issuerBinding } from "./signer-binding.js";

/** The token type a consent object must carry, so a consent cannot be passed off as anything else. */
export const CONSENT_TYP = "seshat-consent+jwt";

/** How long a consent stays usable when the caller does not say. */
export const CONSENT_DEFAULT_SECONDS = 10 * 60;

export interface ConsentAction {
  resource: string;
  action: string;
}

export interface ConsentShown {
  /** The question the person was asked, in their own words. */
  title: string;
  /** The detail they were shown: amounts, recipients, what happens on yes. */
  detail?: string;
}

export interface ConsentClaims {
  iss: string;
  sub: string;
  iat: string;
  exp: string;
  jti: string;
  action: ConsentAction;
  /** The hash of the exact request this agreement is for. */
  request_hash: string;
  /** What the person was shown when they agreed. */
  shown: ConsentShown;
}

/** The hash a request is bound by: RFC 8785 canonical form, then SHA-256. */
export function requestHash(request: unknown): string {
  return createHash("sha256").update(canonicalize(request)).digest("hex");
}

export interface IssueConsentOptions {
  /** The person agreeing. */
  personDid: string;
  /** The agent that may act on this agreement. */
  agentDid: string;
  action: ConsentAction;
  /** The exact request the agreement is for; it is hashed, never copied. */
  request: unknown;
  shown: ConsentShown;
  key: { keyId: string; privateKeyJwk: Record<string, unknown> };
  now: Date;
  expiresAt?: Date;
  lifetimeSeconds?: number;
}

/**
 * Sign a consent object.
 *
 * The person's key signs it, so a verifier needs nothing but the person's public key and the request
 * it is asking about.
 */
export function issueConsent(options: IssueConsentOptions): string {
  const lifetime = options.lifetimeSeconds ?? CONSENT_DEFAULT_SECONDS;
  const expiresAt = options.expiresAt ?? new Date(options.now.getTime() + lifetime * 1000);
  if (expiresAt.getTime() <= options.now.getTime()) throw new Error("a consent cannot expire before or when it is signed");
  if (typeof options.shown?.title !== "string" || options.shown.title.trim() === "") {
    throw new Error("a consent records the question the person was asked; a blank title is not one");
  }
  const claims: ConsentClaims = {
    iss: options.personDid,
    sub: options.agentDid,
    iat: options.now.toISOString(),
    exp: expiresAt.toISOString(),
    jti: randomUUID(),
    action: options.action,
    request_hash: requestHash(options.request),
    shown: options.shown,
  };
  const header = { alg: "EdDSA", typ: CONSENT_TYP, kid: `${options.personDid}#${options.key.keyId}` };
  const protectedField = Buffer.from(JSON.stringify(header)).toString("base64url");
  const payload = Buffer.from(JSON.stringify(claims)).toString("base64url");
  const signingInput = `${protectedField}.${payload}`;
  const signature = cryptoSign(null, Buffer.from(signingInput, "utf8"), createPrivateKey({ key: options.key.privateKeyJwk as never, format: "jwk" }));
  return `${signingInput}.${signature.toString("base64url")}`;
}

export interface VerifyConsentOptions {
  /** The key for a `kid`, or null when this verifier does not know it. */
  resolveKey: (keyid: string) => Record<string, unknown> | null;
  /** The request being authorized. The consent must have been given for this one. */
  request: unknown;
  /** Who is presenting the consent, when the caller is known. */
  agentDid?: string;
  now: Date;
}

export interface ConsentVerdict {
  valid: boolean;
  claims: ConsentClaims | null;
  checks: Array<{ id: string; status: "pass" | "fail"; detail: string }>;
  errors: string[];
}

/**
 * Check a consent object against the request it is presented for.
 *
 * The binding check is the one that matters: a valid signature over a consent for a different request
 * is not consent to this one, and saying so is the whole reason this is an object rather than a flag.
 */
export function verifyConsent(compact: string, options: VerifyConsentOptions): ConsentVerdict {
  const checks: ConsentVerdict["checks"] = [];
  const errors: string[] = [];
  const parts = compact.split(".");
  if (parts.length !== 3) {
    return { valid: false, claims: null, checks: [], errors: ["a consent is a compact JWS with three parts"] };
  }
  let header: { alg?: unknown; typ?: unknown; kid?: unknown };
  let claims: ConsentClaims;
  try {
    header = JSON.parse(Buffer.from(parts[0] as string, "base64url").toString("utf8")) as typeof header;
    claims = JSON.parse(Buffer.from(parts[1] as string, "base64url").toString("utf8")) as ConsentClaims;
  } catch {
    return { valid: false, claims: null, checks: [], errors: ["a consent's header or payload is not JSON"] };
  }
  if (header.typ !== CONSENT_TYP) errors.push(`the object is typed ${JSON.stringify(header.typ)} rather than ${CONSENT_TYP}`);
  if (header.alg !== "EdDSA") errors.push(`the consent is signed with ${JSON.stringify(header.alg)} rather than EdDSA`);
  const key = typeof header.kid === "string" ? options.resolveKey(header.kid) : null;
  const unbound = issuerBinding(header.kid, (claims as { iss?: unknown }).iss);
  if (unbound !== null) errors.push(unbound);
  if (key === null) {
    errors.push(`no key is held for ${JSON.stringify(header.kid)}`);
  } else {
    let verified = false;
    try {
      verified = cryptoVerify(
        null,
        Buffer.from(`${parts[0]}.${parts[1]}`, "utf8"),
        createPublicKey({ key: key as never, format: "jwk" }),
        Buffer.from(parts[2] as string, "base64url"),
      );
    } catch (error) {
      errors.push(`the consent could not be checked: ${(error as Error).message}`);
    }
    checks.push({ id: "signature", status: verified ? "pass" : "fail", detail: verified ? `signed by ${claims.iss}` : "the signature does not verify" });
    if (!verified) errors.push("the consent's signature does not verify");
  }

  const expected = requestHash(options.request);
  const bound = claims.request_hash === expected;
  checks.push({
    id: "binding",
    status: bound ? "pass" : "fail",
    detail: bound ? "the consent is for this request" : "the consent was given for a different request",
  });
  if (!bound) errors.push("the consent is not for this request");

  const expiresAt = Date.parse(claims.exp);
  const live = !Number.isNaN(expiresAt) && expiresAt > options.now.getTime();
  checks.push({ id: "window", status: live ? "pass" : "fail", detail: live ? `usable until ${claims.exp}` : `expired at ${claims.exp}` });
  if (!live) errors.push("the consent has expired");

  if (options.agentDid !== undefined) {
    const actor = claims.sub === options.agentDid;
    checks.push({ id: "actor", status: actor ? "pass" : "fail", detail: actor ? `${claims.sub} is the agent this consent names` : `the consent names ${claims.sub}, not ${options.agentDid}` });
    if (!actor) errors.push("the consent names another agent");
  }

  return { valid: errors.length === 0, claims, checks, errors };
}
