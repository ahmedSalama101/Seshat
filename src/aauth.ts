// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The AAuth bridge: an agent's DID, presented to a resource that speaks AAuth.
 *
 * AAuth (OpenID Foundation, AAuth Protocol 1.0 draft 00, 6 December 2026) is how a resource decides
 * whether to serve an agent: the agent proves which agent it is with an agent token, and the resource
 * asks for more - a person token, an auth token - when the request needs more. Everything is built on
 * RFC 9421 HTTP message signatures and proof-of-possession keys, which is exactly what this protocol
 * already is.
 *
 * What this file adds is the part that does not exist on either side alone: the mapping. An AAuth
 * agent is identified as `aauth:local@provider-domain`, assigned by its agent provider. A Seshat agent
 * is a DID with a verification key. So a bridge needs three things and nothing more:
 *
 * - an identifier derived from the DID, so the same agent always presents the same name;
 * - an agent token, signed by the DID's own verification key, whose `cnf.jwk` is that key - which is
 *   what makes the token a proof of possession rather than a bearer string;
 * - the `Signature-Key` header that carries the token beside an RFC 9421 signature over the request.
 *
 * The DID is also carried as an extension claim (`seshat_did`), which the draft allows: an agent
 * provider may add claims, and a verifier that does not know one must ignore it. A resource that
 * knows this protocol can therefore go from an AAuth identifier back to a DID and check the same
 * documents it already checks.
 */

import { randomUUID } from "node:crypto";
import { CompactSign, compactVerify, importJWK } from "jose";

/** The token type an agent token must carry (AAuth 5.3.1). */
export const AAUTH_AGENT_TOKEN_TYP = "aa-agent+jwt";

/** The metadata document name the `dwk` claim must name (AAuth 5.3.1, 11.2.1). */
export const AAUTH_AGENT_DWK = "aauth-agent.json";

/** Where an agent provider publishes that document (AAuth 11.2.1). */
export const AAUTH_AGENT_METADATA_PATH = "/.well-known/aauth-agent.json";

/** An agent token should not outlive a day (AAuth 5.3.1). */
export const AAUTH_AGENT_TOKEN_MAX_SECONDS = 24 * 60 * 60;

/** The requirement a resource raises when it needs the agent's identity (AAuth 6.1, 11.6.2). */
export const AAUTH_REQUIREMENT_AGENT_TOKEN = "agent-token";

/**
 * Whether a value is a server identifier (AAuth 11.1.1): https, scheme and host only, lowercase, no
 * port, path, query, fragment or trailing slash.
 */
export function isServerIdentifier(value: unknown): boolean {
  if (typeof value !== "string" || value === "") return false;
  if (value !== value.toLowerCase()) return false;
  if (!value.startsWith("https://")) return false;
  const rest = value.slice("https://".length);
  if (rest === "" || rest.includes("/") || rest.includes("?") || rest.includes("#") || rest.includes(":")) return false;
  return /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(rest);
}

/** Whether a value is an agent identifier (AAuth 5.2): `aauth:local@domain`. */
export function isAgentIdentifier(value: unknown): boolean {
  if (typeof value !== "string") return false;
  const match = /^aauth:([A-Za-z0-9\-_+.]+)@(.+)$/.exec(value);
  if (match === null) return false;
  const local = match[1] as string;
  const domain = match[2] as string;
  if (local === "" || local.length > 255) return false;
  if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(domain)) return false;
  return true;
}

/**
 * The AAuth identifier this DID presents, derived so that it is stable and readable.
 *
 * The local part is the DID's own method-specific identifier with characters AAuth does not allow
 * replaced, and the domain is the provider's: the provider is what assigns identifiers, so the
 * identifier has to sit under it. It is deliberately not reversible arithmetic - the DID travels in
 * the token's `seshat_did` claim, which is where a reader should take it from.
 */
export function agentIdentifierFor(options: { did: string; provider: string }): string {
  if (!isServerIdentifier(options.provider)) {
    throw new Error(`${JSON.stringify(options.provider)} is not a server identifier`);
  }
  const suffix = options.did.replace(/^did:seshat:/, "").slice(0, 32).toLowerCase();
  if (!/^[a-z0-9]+$/.test(suffix) || suffix === "") {
    throw new Error(`${JSON.stringify(options.did)} is not a did:seshat identifier`);
  }
  const domain = options.provider.slice("https://".length);
  return `aauth:seshat-${suffix}@${domain}`;
}

export interface AgentProviderMetadata {
  issuer: string;
  jwks_uri: string;
  name?: string;
  description?: string;
  documentation_uri?: string;
  callback_endpoint?: string;
  tos_uri?: string;
  policy_uri?: string;
  [field: string]: unknown;
}

/** Build the `aauth-agent.json` document, checking the two members the draft makes required. */
export function agentProviderMetadata(options: AgentProviderMetadata): AgentProviderMetadata {
  if (!isServerIdentifier(options.issuer)) throw new Error(`${JSON.stringify(options.issuer)} is not a server identifier`);
  if (typeof options.jwks_uri !== "string" || !options.jwks_uri.startsWith("https://")) {
    throw new Error("jwks_uri must be an https URL");
  }
  for (const [field, value] of Object.entries(options)) {
    if (field.endsWith("_endpoint") && value !== undefined) {
      if (typeof value !== "string" || !value.startsWith("https://") || value.includes("?") || value.includes("#")) {
        throw new Error(`${field} must be an https URL with no query or fragment`);
      }
    }
  }
  return options;
}

export interface IssueAgentTokenOptions {
  /** The agent's DID. */
  did: string;
  /** The agent provider's server identifier; becomes `iss`. */
  provider: string;
  /** The DID's verification key: it signs the token and its public half becomes `cnf.jwk`. */
  key: { keyId: string; privateKeyJwk: Record<string, unknown>; publicKeyJwk: Record<string, unknown> };
  /** The agent's person server, when it has one (AAuth 5.3.1). */
  ps?: string;
  /** The parent agent identifier, when this is a sub-agent (AAuth 5.3.1, 10.2). */
  parentAgent?: string;
  now?: Date;
  lifetimeSeconds?: number;
}

export interface AgentTokenClaims {
  iss: string;
  sub: string;
  dwk: string;
  jti: string;
  iat: number;
  exp: number;
  cnf: { jwk: Record<string, unknown> };
  seshat_did: string;
  ps?: string;
  parent_agent?: string;
}

/**
 * Issue an agent token for a DID.
 *
 * The header carries a fully-specified algorithm, because the draft refuses the polymorphic `EdDSA`
 * and `none`: a verifier must not have to guess what it is checking. `cnf.jwk` carries the same key
 * that signs the token, which is what makes presenting the token a proof of possession.
 */
export async function issueAgentToken(options: IssueAgentTokenOptions): Promise<string> {
  const now = options.now ?? new Date();
  const iat = Math.floor(now.getTime() / 1000);
  const lifetime = options.lifetimeSeconds ?? AAUTH_AGENT_TOKEN_MAX_SECONDS;
  if (!Number.isInteger(lifetime) || lifetime <= 0) throw new Error("a token lifetime is a positive number of seconds");
  if (lifetime > AAUTH_AGENT_TOKEN_MAX_SECONDS) {
    throw new Error(`an agent token should not outlive ${AAUTH_AGENT_TOKEN_MAX_SECONDS}s, asked for ${lifetime}s`);
  }
  if (options.ps !== undefined && !isServerIdentifier(options.ps)) throw new Error(`${JSON.stringify(options.ps)} is not a server identifier`);
  if (options.parentAgent !== undefined && !isAgentIdentifier(options.parentAgent)) {
    throw new Error(`${JSON.stringify(options.parentAgent)} is not an agent identifier`);
  }
  const claims: AgentTokenClaims = {
    iss: options.provider,
    sub: agentIdentifierFor({ did: options.did, provider: options.provider }),
    dwk: AAUTH_AGENT_DWK,
    jti: randomUUID(),
    iat,
    exp: iat + lifetime,
    cnf: { jwk: { ...options.key.publicKeyJwk, alg: "Ed25519" } },
    seshat_did: options.did,
    ...(options.ps !== undefined ? { ps: options.ps } : {}),
    ...(options.parentAgent !== undefined ? { parent_agent: options.parentAgent } : {}),
  };
  return await new CompactSign(new TextEncoder().encode(JSON.stringify(claims)))
    .setProtectedHeader({ alg: "Ed25519", typ: AAUTH_AGENT_TOKEN_TYP, kid: options.key.keyId })
    .sign(await importJWK(options.key.privateKeyJwk as never, "Ed25519"));
}

export interface VerifyAgentTokenOptions {
  /** The provider's keys, as its JWKS publishes them. */
  jwks: { keys: Array<Record<string, unknown>> };
  now?: Date;
  /**
   * The key that signed the HTTP request carrying this token.
   *
   * Required for a verdict to be valid: without it there is nothing to bind the token to, and the token
   * is a bearer string that anyone who copies it can present. It stays optional in the type so that a
   * caller can ask the question "is this token bound to this request?" and get a named refusal rather
   * than a type error.
   */
  requestSigningKey?: Record<string, unknown>;
}

export interface AgentTokenVerdict {
  valid: boolean;
  claims: AgentTokenClaims | null;
  errors: string[];
}

function sameKey(a: Record<string, unknown>, b: Record<string, unknown>): boolean {
  return a["kty"] === b["kty"] && a["crv"] === b["crv"] && a["x"] === b["x"] && a["y"] === b["y"];
}

/**
 * Check an agent token against the rules the draft gives it (5.3.3 and 11.5.2).
 *
 * Every refusal names the reason: a token with the wrong type, a metadata name this protocol does not
 * publish, an algorithm that is not fully specified, an unknown key, a signature that does not
 * verify, an expiry in the past, an issuer that is not a server identifier, a missing binding, and a
 * lifetime past the day the draft recommends.
 */
export async function verifyAgentToken(token: string, options: VerifyAgentTokenOptions): Promise<AgentTokenVerdict> {
  const errors: string[] = [];
  const now = Math.floor((options.now ?? new Date()).getTime() / 1000);
  const parts = token.split(".");
  if (parts.length !== 3) return { valid: false, claims: null, errors: ["the token is not a compact JWS"] };
  let header: { alg?: unknown; typ?: unknown; kid?: unknown };
  try {
    header = JSON.parse(Buffer.from(parts[0] as string, "base64url").toString("utf8")) as typeof header;
  } catch {
    return { valid: false, claims: null, errors: ["the token's header is not JSON"] };
  }
  if (header.typ !== AAUTH_AGENT_TOKEN_TYP) errors.push(`the token is typed ${JSON.stringify(header.typ)} rather than ${AAUTH_AGENT_TOKEN_TYP}`);
  if (header.alg !== "Ed25519") errors.push(`the token is signed with ${JSON.stringify(header.alg)}, and the draft refuses anything but a fully-specified Ed25519`);
  if (typeof header.kid !== "string") errors.push("the token names no key");

  let claims: AgentTokenClaims;
  try {
    claims = JSON.parse(Buffer.from(parts[1] as string, "base64url").toString("utf8")) as AgentTokenClaims;
  } catch {
    return { valid: false, claims: null, errors: [...errors, "the token's payload is not JSON"] };
  }
  if (claims.dwk !== AAUTH_AGENT_DWK) errors.push(`the token's dwk is ${JSON.stringify(claims.dwk)} rather than ${AAUTH_AGENT_DWK}`);
  if (!isServerIdentifier(claims.iss)) errors.push(`${JSON.stringify(claims.iss)} is not a server identifier`);
  if (!isAgentIdentifier(claims.sub)) errors.push(`${JSON.stringify(claims.sub)} is not an agent identifier`);
  if (typeof claims.exp !== "number" || claims.exp <= now) errors.push(`the token expired at ${String(claims.exp)} and this verifier's clock is ${now}`);
  if (typeof claims.iat === "number" && typeof claims.exp === "number" && claims.exp - claims.iat > AAUTH_AGENT_TOKEN_MAX_SECONDS) {
    errors.push(`the token claims ${claims.exp - claims.iat}s, past the ${AAUTH_AGENT_TOKEN_MAX_SECONDS}s an agent token should live`);
  }
  const boundKey = claims.cnf?.jwk;
  if (typeof boundKey !== "object" || boundKey === null) {
    errors.push("the token carries no cnf.jwk, so presenting it would prove nothing");
  } else if (boundKey["alg"] !== "Ed25519") {
    errors.push(`cnf.jwk carries ${JSON.stringify(boundKey["alg"])} rather than a fully-specified Ed25519`);
  }

  const key = typeof header.kid === "string" ? options.jwks.keys.find((candidate) => candidate["kid"] === header.kid) : undefined;
  if (key === undefined) {
    errors.push(`no key ${JSON.stringify(header.kid)} is published by the provider`);
  } else {
    try {
      // The algorithm is named here rather than inferred: a verifier that accepts whatever the token
      // says it was signed with has handed the choice to whoever wrote the token.
      await compactVerify(token, await importJWK(key as never, "Ed25519"), { algorithms: ["Ed25519"] });
    } catch (error) {
      errors.push(`the token's signature does not verify: ${(error as Error).message}`);
    }
  }

  // The binding is the whole point of cnf.jwk, so a check that skips it when the caller does not pass a
  // key turns the token into a bearer string: whoever copies it presents it and passes. So a verdict
  // without the request's key is a refusal that says what is missing, not a pass with one fewer check.
  if (options.requestSigningKey === undefined) {
    errors.push("the token was checked without the request's signing key, so nothing ties it to this caller and it is a bearer string");
  } else if (typeof boundKey === "object" && boundKey !== null && !sameKey(boundKey, options.requestSigningKey)) {
    errors.push("cnf.jwk is not the key that signed the request, so the token is not bound to this caller");
  }

  return { valid: errors.length === 0, claims, errors };
}

/** The `Signature-Key` header that carries an agent token (AAuth 5.3.2). */
export function signatureKeyHeader(token: string): string {
  return `sig=jwt; jwt="${token}"`;
}

export interface ParsedSignatureKey {
  /** The signature label the token belongs to. */
  label: string;
  jwt: string;
}

/**
 * Parse a `Signature-Key` header.
 *
 * The draft says a request carries exactly one member and that a server refuses one with more, so
 * more than one member is an error here rather than a first-wins guess.
 */
export function parseSignatureKey(header: string | undefined): { ok: true; value: ParsedSignatureKey } | { ok: false; problem: string } {
  if (typeof header !== "string" || header.trim() === "") return { ok: false, problem: "the request carries no Signature-Key header" };
  const members = header.split(",").map((part) => part.trim()).filter((part) => part !== "");
  if (members.length !== 1) return { ok: false, problem: `Signature-Key carries ${members.length} members and the draft allows exactly one` };
  const member = members[0] as string;
  const eq = member.indexOf("=");
  if (eq === -1) return { ok: false, problem: "Signature-Key is not a dictionary member" };
  const label = member.slice(0, eq).trim();
  const rest = member.slice(eq + 1);
  const jwt = /jwt="([^"]+)"/.exec(rest)?.[1];
  if (label === "" || jwt === undefined) return { ok: false, problem: "Signature-Key needs a label and a jwt member" };
  return { ok: true, value: { label, jwt } };
}

export interface AAuthRequirement {
  requirement: string;
  params: Record<string, string>;
}

/** The `AAuth-Requirement` header a server sends (AAuth 11.6.1). */
export function aauthRequirementHeader(value: AAuthRequirement): string {
  const params = Object.entries(value.params).map(([name, parameter]) => `; ${name}="${parameter}"`).join("");
  return `requirement=${value.requirement}${params}`;
}

/** Parse one back. Unknown parameters are kept: the draft says to ignore them, not to drop them. */
export function parseAAuthRequirement(header: string | undefined): AAuthRequirement | null {
  if (typeof header !== "string") return null;
  const requirement = /requirement=([A-Za-z0-9_-]+)/.exec(header)?.[1];
  if (requirement === undefined) return null;
  const params: Record<string, string> = {};
  for (const match of header.matchAll(/;\s*([A-Za-z0-9_-]+)="([^"]*)"/g)) {
    params[match[1] as string] = match[2] as string;
  }
  return { requirement, params };
}

/** The challenge a resource raises when it needs the agent's identity (AAuth 6.1). */
export function agentTokenChallenge(): { status: 401; headers: Record<string, string> } {
  return { status: 401, headers: { "aauth-requirement": aauthRequirementHeader({ requirement: AAUTH_REQUIREMENT_AGENT_TOKEN, params: {} }) } };
}
