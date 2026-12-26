// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A verified-identity credential, and the owner link that lets an agent borrow it (SPEC §12.10).
 *
 * The protocol needed a way to say "a licensed provider checked that a real person stands behind this
 * agent" without becoming a place where identity documents are stored. So the credential is about the
 * **human**, it lives in the human's own passport, and it carries the proof and never the documents:
 * who issued it, what assurance level they assert, when, and about which DID. No name, no number, no
 * image, nothing that would make a passport a surveillance record.
 *
 * An agent's C1 names its owner. A verifier holding both files walks one hop - agent, owner, provider -
 * and can say three things it could not say before: a licensed provider attested this human, this human
 * owns this agent, and the agent holds these capabilities. It never sees the human's data, because
 * there is none in the file.
 *
 * Two boundaries this module keeps, because each is a way the feature could go wrong:
 *
 *   - **A provider counts only if the verifier configured it.** The credential's signature is checked
 *     against a card the verifier holds from its own configuration, the same rule the passport applies
 *     to every issuer (§7.1). A credential from a provider nobody configured is a claim by a stranger.
 *   - **An agent without a verified owner still verifies.** The link is reported, not required: an
 *     owner-less agent is a legitimate agent, and a verifier is told the difference rather than being
 *     handed a refusal for a passport that is otherwise sound.
 */

import { compactVerify } from "jose";
import { isDidSeshat, parseKeyId, publicJwkFromMultibase } from "./didseshat.js";
import { decodeCredentialHeader, PassportError } from "./issue.js";
import { verifiedCardFor, type WorkKeyContext } from "./work.js";
import type { CheckResult } from "./verify.js";
import type { PassportEnvelope, TrustLevel } from "./types.js";

/** The credential's `typ`, so a JWS for something else cannot be passed off as identity verification. */
export const VERIFIED_IDENTITY_TYP = "seshat-verified-identity+jws";

/**
 * The assurance a provider asserts. Three levels, and the names say what was checked rather than how
 * good it is: a document was inspected, the document's holder was present, or the check went further.
 */
export const ASSURANCE_LEVELS = ["documentary", "documentary-and-liveness", "enhanced"] as const;
export type AssuranceLevel = (typeof ASSURANCE_LEVELS)[number];

/**
 * What the credential says. This is the whole payload: nothing about the person, only about the check.
 */
export interface VerifiedIdentityClaim {
  /** The provider's DID. */
  iss: string;
  /** The human's DID. Must be the subject of the passport that carries it. */
  sub: string;
  /** What the provider checked. */
  assurance_level: AssuranceLevel;
  /** When it checked it, as RFC 3339 with an offset. */
  verified_at: string;
  /** Optional: the jurisdiction or regime the check was performed under. */
  regime?: string;
}

/** Members a claim may carry. Anything else is refused, which is what keeps documents out. */
const ALLOWED_CLAIM_MEMBERS = new Set(["iss", "sub", "assurance_level", "verified_at", "regime"]);

const ISO_DATETIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/;

/** Problems with a claim, as a list. Empty means it is well formed and carries no personal data. */
export function validateVerifiedIdentityClaim(claim: unknown): string[] {
  const issues: string[] = [];
  if (claim === null || typeof claim !== "object" || Array.isArray(claim)) return ["the claim must be an object"];
  const c = claim as Record<string, unknown>;
  if (!isDidSeshat(c.iss)) issues.push("iss must be the provider's did:seshat identifier");
  if (!isDidSeshat(c.sub)) issues.push("sub must be the human's did:seshat identifier");
  if (typeof c.assurance_level !== "string" || !(ASSURANCE_LEVELS as readonly string[]).includes(c.assurance_level)) {
    issues.push(`assurance_level must be one of ${ASSURANCE_LEVELS.join(", ")}`);
  }
  if (typeof c.verified_at !== "string" || !ISO_DATETIME.test(c.verified_at)) {
    issues.push("verified_at must be an RFC 3339 timestamp with an offset");
  }
  if (c.regime !== undefined && (typeof c.regime !== "string" || c.regime.trim().length === 0)) {
    issues.push("regime, when present, must be a non-empty string");
  }
  for (const key of Object.keys(c)) {
    if (!ALLOWED_CLAIM_MEMBERS.has(key)) {
      issues.push(
        `${key} is not a member of a verified-identity claim: this credential carries the proof of a check, never the documents behind it`,
      );
    }
  }
  return issues;
}

/** Read a claim out of a compact JWS without verifying it. Throws on anything that is not one. */
export function decodeVerifiedIdentity(credential: string): { claim: VerifiedIdentityClaim; header: Record<string, unknown> } {
  if (typeof credential !== "string") throw new PassportError("the verified-identity credential must be a compact JWS");
  const header = decodeCredentialHeader(credential);
  let claim: unknown;
  try {
    claim = JSON.parse(Buffer.from(credential.split(".")[1] as string, "base64url").toString("utf8"));
  } catch {
    throw new PassportError("the verified-identity claim is not valid base64url JSON");
  }
  const issues = validateVerifiedIdentityClaim(claim);
  if (issues.length > 0) throw new PassportError("the verified-identity claim is malformed", issues);
  return { claim: claim as VerifiedIdentityClaim, header };
}

/** Where the owner link was read from, and what the verifier made of it. */
export type OwnerSource = "owner_did" | "creator_did" | "none";

export interface OwnerVerdict {
  /** The owner the agent names, and which member named it. */
  owner: string | null;
  source: OwnerSource;
  /** Whether the owner's own passport verified, when the caller supplied it. */
  ownerPassportValid: boolean;
  /** The provider that attested the human, and the assurance it asserted. */
  provider: string | null;
  assurance: AssuranceLevel | null;
  /** `role-attested` only when the verifier configured the provider; null otherwise. */
  trust: TrustLevel | null;
  /** The check lines, in the same shape every other verdict uses. */
  checks: CheckResult[];
  errors: string[];
}

export interface VerifyOwnerOptions {
  /** The agent's passport: its C1 names the owner. */
  agent: PassportEnvelope;
  /** The owner's own passport, when the verifier has it. Without it the link is reported unverified. */
  ownerPassport?: PassportEnvelope | null;
  /** Cards for the parties involved, as the work loop and the passport already resolve keys. */
  ctx: WorkKeyContext;
  /**
   * The identity providers this verifier accepts, from its own configuration. A credential from a
   * provider that is not here is a claim by a stranger, and the verdict says so.
   */
  identityProviders?: Record<string, string>;
}

/** The owner an agent's C1 names: `owner_did` when present, else `creator_did`, else nothing. */
export function ownerOf(agent: PassportEnvelope): { owner: string | null; source: OwnerSource } {
  const payload = decodeC1Payload(agent);
  if (payload === null) return { owner: null, source: "none" };
  const { owner_did: owned, creator_did: creator } = payload.layer;
  if (typeof owned === "string" && owned.length > 0) return { owner: owned, source: "owner_did" };
  if (typeof creator === "string" && creator.length > 0) return { owner: creator, source: "creator_did" };
  return { owner: null, source: "none" };
}

/**
 * The C1 payload of a passport, decoded and unverified: the JWS body, whose `sub` is the subject and
 * whose `layer` holds the identity claims.
 *
 * Unverified on purpose. This answers "what does this file say" - the walk is a question about the
 * file's own claims - and the credential's own signature is checked where it is read.
 */
function decodeC1Payload(passport: PassportEnvelope): { sub: unknown; layer: Record<string, unknown> } | null {
  const credential = passport?.credentials?.C1_core_identity;
  if (typeof credential !== "string") return null;
  try {
    const payload = JSON.parse(Buffer.from(credential.split(".")[1] as string, "base64url").toString("utf8")) as {
      sub?: unknown;
      layer?: unknown;
    };
    const layer = payload?.layer;
    if (layer === null || typeof layer !== "object" || Array.isArray(layer)) return null;
    return { sub: payload.sub, layer: layer as Record<string, unknown> };
  } catch {
    return null;
  }
}

/**
 * Walk the chain: the agent names an owner, the owner's passport carries a credential, the credential
 * was signed by a provider this verifier accepts.
 *
 * Nothing here decides whether the passport is valid. It answers one question - is the human behind
 * this agent verified, by whom, and how strongly - and every failure is a line rather than a refusal,
 * so an agent with no verified owner still verifies and the difference is visible.
 */
export async function verifyOwnerLink(options: VerifyOwnerOptions): Promise<OwnerVerdict> {
  const checks: CheckResult[] = [];
  const errors: string[] = [];
  const pass = (id: string, detail: string) => checks.push({ id, status: "pass", detail });
  const fail = (id: string, detail: string) => {
    checks.push({ id, status: "fail", detail });
    errors.push(`${id}: ${detail}`);
  };
  const skip = (id: string, detail: string) => checks.push({ id, status: "skipped", detail });

  const { owner, source } = ownerOf(options.agent);
  const verdict: OwnerVerdict = {
    owner,
    source,
    ownerPassportValid: false,
    provider: null,
    assurance: null,
    trust: null,
    checks,
    errors,
  };
  if (owner === null) {
    skip("owner", "this passport names no owner: an agent without one is a legitimate agent, and nothing here is verified about the human behind it");
    return verdict;
  }
  pass("owner", `the agent names ${owner} as its owner, from ${source}${source === "creator_did" ? " (no owner_did was stated, so the creator is read as the owner)" : ""}`);
  if (!options.ownerPassport) {
    skip("owner-passport", `no passport for ${owner} was supplied, so the owner link cannot be walked: the agent still verifies, without that assurance`);
    return verdict;
  }
  const ownerPayload = decodeC1Payload(options.ownerPassport);
  if (ownerPayload === null || typeof ownerPayload.sub !== "string") {
    fail("owner-passport", "the supplied owner passport carries no C1 payload, so it says nothing about who its subject is");
    return verdict;
  }
  return await verifyCarriedCredential({ ...options, verdict, ownerPayload, owner });
}

/** The second half, split so the first reads as the walk it is. */
async function verifyCarriedCredential(
  options: VerifyOwnerOptions & { verdict: OwnerVerdict; ownerPayload: { sub: unknown; layer: Record<string, unknown> }; owner: string },
): Promise<OwnerVerdict> {
  const { verdict, ownerPayload, owner } = options;
  const fail = (id: string, detail: string) => {
    verdict.checks.push({ id, status: "fail", detail });
    verdict.errors.push(`${id}: ${detail}`);
  };
  const pass = (id: string, detail: string) => verdict.checks.push({ id, status: "pass", detail });
  const skip = (id: string, detail: string) => verdict.checks.push({ id, status: "skipped", detail });

  const carrier = ownerPayload.sub;
  if (carrier !== owner) {
    fail("owner-passport", `the supplied passport is about ${String(carrier)}, and the agent names ${owner} as its owner`);
    return verdict;
  }
  verdict.ownerPassportValid = true;

  const carried = ownerPayload.layer.verified_identity;
  if (carried === undefined) {
    skip("verified-identity", `${owner} carries no verified-identity credential: the owner link is stated and not verified`);
    return verdict;
  }
  if (carried === null || typeof carried !== "object" || typeof (carried as { jws?: unknown }).jws !== "string") {
    fail("verified-identity", "verified_identity must be an object carrying a compact JWS in `jws`");
    return verdict;
  }
  const credential = (carried as { jws: string }).jws;

  let decoded: ReturnType<typeof decodeVerifiedIdentity>;
  try {
    decoded = decodeVerifiedIdentity(credential);
  } catch (error) {
    fail("verified-identity", error instanceof Error ? error.message : "the credential could not be read");
    return verdict;
  }
  const { claim, header } = decoded;
  if (header.typ !== VERIFIED_IDENTITY_TYP) {
    fail("verified-identity", `the credential is a ${JSON.stringify(header.typ)}, not a ${VERIFIED_IDENTITY_TYP}`);
    return verdict;
  }
  if (header.alg !== "EdDSA") {
    fail("verified-identity", `the credential is signed with ${JSON.stringify(header.alg)}, not EdDSA`);
    return verdict;
  }
  if (claim.sub !== owner) {
    fail("verified-identity", `the credential is about ${claim.sub}, and the owner is ${owner}: a provider's word about somebody else is not evidence about this owner`);
    return verdict;
  }
  verdict.provider = claim.iss;
  verdict.assurance = claim.assurance_level;

  // The provider counts only if this verifier configured it: the same rule the passport applies to
  // every issuer, and the reason a credential from an unlisted provider establishes nothing here.
  const card = await verifiedCardFor({ cards: options.identityProviders ?? {} }, claim.iss);
  if (!card) {
    fail("identity-provider", `${claim.iss} attested this owner, and this verifier holds no card for it: a provider nobody configured is a stranger, so nothing is established`);
    return verdict;
  }
  let fragment: string;
  try {
    const parsed = parseKeyId(typeof header.kid === "string" ? header.kid : "");
    if (parsed.did !== claim.iss) {
      fail("identity-provider", "the credential names a key of another DID");
      return verdict;
    }
    fragment = parsed.fragment;
  } catch (error) {
    fail("identity-provider", `the credential header is unreadable: ${error instanceof Error ? error.message : "?"}`);
    return verdict;
  }
  const key = (await import("./identity.js")).findKey(card, fragment, { at: new Date(claim.verified_at) });
  if (!key) {
    fail("identity-provider", `${fragment} is not a key ${claim.iss} held at ${claim.verified_at}`);
    return verdict;
  }
  try {
    await compactVerify(credential, publicJwkFromMultibase(key.public_key_multibase), { algorithms: ["EdDSA"] });
  } catch {
    fail("identity-provider", `the credential does not verify against ${fragment}`);
    return verdict;
  }
  verdict.trust = "role-attested";
  pass(
    "verified-identity",
    `${claim.iss} attested at ${claim.verified_at} that ${owner} is a verified human at assurance ${claim.assurance_level}${claim.regime ? ` under ${claim.regime}` : ""}`,
  );
  return verdict;
}
