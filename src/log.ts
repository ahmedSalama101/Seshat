// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The registration log (Seshat v0.4, Phase 9): making equivocation provable.
 *
 * Federation's honest residual was this: one home per DID is a rule that registries and
 * verifiers keep, and a DID's own holder can break it by signing two passports that name two
 * different homes and registering each at its home. Each registry then holds a true record, and
 * nothing in the protocol could show it. A monitor comparing answers could notice; nothing made
 * the notice into evidence.
 *
 * This module makes it evidence. Every registry appends every registration, revocation and
 * deactivation to a log, and publishes a signed tree head over that log:
 *
 *   - an entry is hashed as `SHA3-256(0x00 || canonical(entry))`, and two children as
 *     `SHA3-256(0x01 || left || right)` — RFC 9162's domain separation, so a leaf can never be
 *     read as a node;
 *   - the head is a JWS by the registry's own verification key over `{iss, tree_size, root, iat}`,
 *     so it says *this registry* claimed *this log* at *this time*;
 *   - an entry comes with an audit path, so a third party can check that one entry is in the
 *     tree the head covers without downloading the log.
 *
 * Two of those heads are enough to prove equivocation: registry A's head covers an entry saying
 * DID D is homed at A, registry B's head covers an entry saying D is homed at B, both signatures
 * verify, both inclusion proofs check. That is an `SeshatEquivocationProof`, and a verifier that is
 * handed one refuses the passport (`verifyFederatedPassport`, check `equivocation`).
 *
 * ## What the log does and does not give you
 *
 * It proves **what a registry said, and when**. A signed head with an inclusion proof is
 * evidence that survives the registry changing its mind: the entry cannot be denied later
 * without the signature failing.
 *
 * It does not prove **that a registry said everything**. A registry can leave an entry out of
 * its log, and a head over a log that omits it is perfectly valid. It can also run two logs and
 * show one to each visitor. What catches that is a monitor that sees both — which is why the
 * monitor here is a real component with a real test, and why the honest statement in SPEC §18.5
 * is that detection requires a monitor, and that a monitor sees only what it is shown.
 *
 * Nor is there a compact consistency proof: a monitor checks append-only by comparing the leaf
 * hashes it saw last time with the ones it sees now, which means it fetches the whole log. A log
 * too large to fetch cannot be monitored this way, and gossip between monitors is not
 * implemented, so a registry can serve different logs to different monitors and only a monitor
 * that talks to another one would find out.
 */

import { isDateSeconds, isoOrNull, isoText } from "./time.js";
import { createHash } from "node:crypto";
import { CompactSign, compactVerify } from "jose";
import { canonicalize } from "./canonical.js";
import { isDidSeshat, keyIdFor, parseKeyId, publicJwkFromMultibase } from "./didseshat.js";
import { httpRequest } from "./http.js";
import { findKey, instantOf } from "./identity.js";
import { decodeCredentialHeader, decodeLayerCredential, PassportError } from "./issue.js";
import { signingKey } from "./keys.js";
import { verifyRegistryCard } from "./registry-card.js";
import type { AgentKeyPair, C1CoreIdentity } from "./types.js";

export const TREE_HEAD_TYPE = "seshat-log-tree-head";
export const EQUIVOCATION_PROOF_TYPE = "SeshatEquivocationProof";

/** A registry, as the log code needs it: a DID and where it answers. */
export interface LogRegistry {
  did: string;
  url: string;
}

export type LogEntryType =
  | "registration"
  | "revocation"
  | "deactivation"
  | "contest"
  | "vouch"
  // R-099: a sanction the registry imposed, and its lift. Both are entries because a state that flips
  // back with no record is worse than one that stays stuck.
  | "sanction-suspension"
  | "sanction-lift"
  | "mtp-report";

/**
 * One thing a registry did, in the order it did it.
 *
 * The fields are the ones a monitor or a verifier needs to make sense of the entry without the
 * registry: which DID, which passport, and which registry speaks for it.
 */
export interface LogEntry {
  type: LogEntryType;
  /** The registry that recorded this. Always the log owner; a check, not a claim. */
  registry: string;
  did: string;
  at: string;
  /** Registration only. */
  kind?: "agent" | "issuer";
  /** Registration only: the registry that speaks for the DID, which is the log owner. */
  home_registry?: string;
  passport_hash?: string;
  credentials_hash?: string;
  status_list_index?: number;
  /** Revocation and deactivation. */
  reason?: string | null;
  /**
   * Revocation only: which of the three authorities acted (R-036). Absent on a revocation recorded
   * before this was kept, and absent means "not recorded" rather than "no authority".
   */
  authority?: "self" | "security" | "governance" | null;
  /** Vouch only: the registered DID that put its name to `did` (the subject), and the role. */
  voucher?: string;
  role?: string;
  /** Vouch only: the signed statement itself, so the record can be checked without the registry. */
  vouch?: string;
  /**
   * Registration only: set when the passport this entry registers was rotated by the DID's recovery
   * key. Every use of a recovery key is recorded here, so a recovery is never silent (SPEC §3).
   */
  recovery?: { key_id: string; rotated_at: string };
}

// ---------------------------------------------------------------------------
// The Merkle tree (RFC 9162 §2.1.1)
// ---------------------------------------------------------------------------

function hashLeafBytes(bytes: Buffer): string {
  return createHash("sha3-256").update(Buffer.from([0x00])).update(bytes).digest("hex");
}

function hashNode(left: string, right: string): string {
  return createHash("sha3-256")
    .update(Buffer.from([0x01]))
    .update(Buffer.from(left, "hex"))
    .update(Buffer.from(right, "hex"))
    .digest("hex");
}

/** The leaf hash of one entry: `SHA3-256(0x00 || canonical(entry))`. */
export function leafHash(entry: LogEntry): string {
  return hashLeafBytes(Buffer.from(canonicalize(entry), "utf8"));
}

/** The largest power of two strictly below `n`, for `n >= 2`. Exported so a consistency proof uses this one. */
export function splitPoint(n: number): number {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

/**
 * One interior node: the two children, domain-separated the way RFC 9162 does it.
 *
 * Exported so the consistency proof in `src/transparency-log.ts` uses this hash rather than a copy of it:
 * two implementations of the same node hash is two ways for one tree to have two roots.
 */
export function merkleNodeHash(left: string, right: string): string {
  return hashNode(left, right);
}

/**
 * The Merkle tree hash of a list of leaf hashes.
 *
 * An empty log hashes the empty string, so "no entries" has a value rather than an absence: a
 * head over nothing is still a signed statement, and a monitor can tell it from no head at all.
 */
export function merkleRoot(leaves: string[]): string {
  if (leaves.length === 0) return hashLeafBytes(Buffer.alloc(0));
  if (leaves.length === 1) return leaves[0] as string;
  const k = splitPoint(leaves.length);
  return hashNode(merkleRoot(leaves.slice(0, k)), merkleRoot(leaves.slice(k)));
}

/** The audit path for one leaf: the siblings from the leaf up to the root. */
export function auditPath(index: number, leaves: string[]): string[] {
  if (index < 0 || index >= leaves.length) {
    throw new PassportError(`leaf ${index} is outside a log of ${leaves.length} entries`);
  }
  if (leaves.length <= 1) return [];
  const k = splitPoint(leaves.length);
  if (index < k) return [...auditPath(index, leaves.slice(0, k)), merkleRoot(leaves.slice(k))];
  return [...auditPath(index - k, leaves.slice(k)), merkleRoot(leaves.slice(0, k))];
}

/**
 * RFC 9162 §2.1.3.2: does `path` prove that `leaf` is entry `index` of a tree of `size` whose
 * root is `root`?
 */
export function verifyInclusion(options: {
  index: number;
  size: number;
  leaf: string;
  path: string[];
  root: string;
}): boolean {
  const { index, size, leaf, path, root } = options;
  if (!Number.isInteger(index) || index < 0 || index >= size || size < 1) return false;
  let fn = index;
  let sn = size - 1;
  let r = leaf;
  for (const sibling of path) {
    if (sn === 0) return false;
    if ((fn & 1) === 1 || fn === sn) {
      r = hashNode(sibling, r);
      if ((fn & 1) === 0) {
        while (fn !== 0 && (fn & 1) === 0) {
          fn >>>= 1;
          sn >>>= 1;
        }
      }
    } else {
      r = hashNode(r, sibling);
    }
    fn >>>= 1;
    sn >>>= 1;
  }
  return sn === 0 && r === root;
}

// ---------------------------------------------------------------------------
// Signed tree heads
// ---------------------------------------------------------------------------

export interface TreeHeadPayload {
  iss: string;
  typ: typeof TREE_HEAD_TYPE;
  tree_size: number;
  root: string;
  iat: number;
}

export interface IssueTreeHeadOptions {
  registryDid: string;
  /** The registry's verification key, the same one its card publishes. */
  key: AgentKeyPair;
  treeSize: number;
  root: string;
  now?: Date;
}

/**
 * Sign a tree head.
 *
 * A tree head is a statement about the past — "at this moment my log had this many entries and
 * this root" — so it carries `iat` and no `exp`: it stays valid as evidence for ever, which is
 * the point of being able to prove equivocation months later.
 */
export async function signTreeHead(options: IssueTreeHeadOptions): Promise<string> {
  if (options.key.role !== "verification") {
    throw new PassportError(`a tree head must be signed with a verification key, got a ${options.key.role} key`);
  }
  if (!isDidSeshat(options.registryDid)) {
    throw new PassportError("a tree head must be issued by a did:seshat identifier");
  }
  if (!Number.isInteger(options.treeSize) || options.treeSize < 0) {
    throw new PassportError(`tree_size must be a non-negative integer, got ${String(options.treeSize)}`);
  }
  const now = options.now ?? new Date();
  const payload: TreeHeadPayload = {
    iss: options.registryDid,
    typ: TREE_HEAD_TYPE,
    tree_size: options.treeSize,
    root: options.root,
    iat: Math.floor(now.getTime() / 1000),
  };
  const key = await signingKey(options.key);
  return await new CompactSign(new TextEncoder().encode(JSON.stringify(payload)))
    .setProtectedHeader({
      alg: "EdDSA",
      typ: "JWT",
      kid: keyIdFor(options.registryDid, options.key.keyId),
    })
    .sign(key);
}

export interface TreeHeadVerdict {
  valid: boolean;
  issuer: string | null;
  treeSize: number | null;
  root: string | null;
  issuedAt: string | null;
  errors: string[];
}

/** Check a tree head against the card of the registry that signed it. */
export async function verifyTreeHead(options: {
  head: string;
  issuerCard: string;
  expectedIssuer?: string;
  now?: Date;
  clockSkewSeconds?: number;
}): Promise<TreeHeadVerdict> {
  try {
    return await verifyTreeHeadUnguarded(options);
  } catch (error) {
    return {
      valid: false,
      issuer: null,
      treeSize: null,
      root: null,
      issuedAt: null,
      errors: [`the verifier could not read this tree head (${error instanceof Error ? error.name : "error"})`],
    };
  }
}

async function verifyTreeHeadUnguarded(options: {
  head: string;
  issuerCard: string;
  expectedIssuer?: string;
  now?: Date;
  clockSkewSeconds?: number;
}): Promise<TreeHeadVerdict> {
  const now = options.now ?? new Date();
  const skew = options.clockSkewSeconds ?? 60;
  const empty: TreeHeadVerdict = { valid: false, issuer: null, treeSize: null, root: null, issuedAt: null, errors: [] };

  const parts = options.head.split(".");
  if (parts.length !== 3) return { ...empty, errors: ["the tree head is not a compact JWS"] };
  let payload: TreeHeadPayload;
  let header: Record<string, unknown>;
  try {
    payload = JSON.parse(Buffer.from(parts[1] as string, "base64url").toString("utf8")) as TreeHeadPayload;
    header = decodeCredentialHeader(options.head);
  } catch {
    return { ...empty, errors: ["the tree head payload is not readable JSON"] };
  }

  const errors: string[] = [];
  const issuer = typeof payload.iss === "string" ? payload.iss : null;
  if (payload.typ !== TREE_HEAD_TYPE) errors.push(`typ must be ${TREE_HEAD_TYPE}, got ${JSON.stringify(payload.typ)}`);
  if (issuer === null || !isDidSeshat(issuer)) errors.push("the tree head names no did:seshat issuer");
  if (options.expectedIssuer !== undefined && issuer !== options.expectedIssuer) {
    errors.push(`this tree head is signed by ${String(issuer)}, not ${options.expectedIssuer}`);
  }
  if (!Number.isInteger(payload.tree_size) || payload.tree_size < 0) errors.push("tree_size is not a non-negative integer");
  if (typeof payload.root !== "string" || !/^[0-9a-f]{64}$/.test(payload.root)) {
    errors.push("root is not a 64-character lowercase hex digest");
  }
  if (!isDateSeconds(payload.iat)) {
    errors.push("the tree head has no iat");
  } else if (payload.iat * 1000 > now.getTime() + skew * 1000) {
    errors.push(`the tree head is dated in the future (${isoText(payload.iat)})`);
  }

  if (errors.length === 0 && typeof header.kid === "string" && issuer !== null) {
    try {
      const card = decodeLayerCredential(options.issuerCard);
      if (card.seshat?.layer !== "C1_core_identity" || card.iss !== issuer || card.sub !== issuer) {
        errors.push(`the card supplied for ${issuer} is not that DID's own C1 credential`);
      } else {
        const { did, fragment } = parseKeyId(header.kid);
        if (did !== issuer) errors.push(`kid names ${did} but the head is issued by ${issuer}`);
        const record = findKey(card.layer as C1CoreIdentity, fragment, { at: instantOf(payload.iat) });
        if (!record) {
          errors.push(`key ${fragment} is not in ${issuer}'s archive`);
        } else {
          await compactVerify(options.head, publicJwkFromMultibase(record.public_key_multibase), { algorithms: ["EdDSA"] });
        }
      }
    } catch (error) {
      errors.push(`the tree head signature does not verify: ${error instanceof Error ? error.message : "?"}`);
    }
  }

  const verdict: TreeHeadVerdict = {
    valid: errors.length === 0,
    issuer,
    treeSize: Number.isInteger(payload.tree_size) ? payload.tree_size : null,
    root: typeof payload.root === "string" ? payload.root : null,
    issuedAt: isoOrNull(payload.iat),
    errors,
  };
  return verdict;
}

// ---------------------------------------------------------------------------
// Evidence: one entry, in one log, at one time
// ---------------------------------------------------------------------------

export interface LogClaim {
  /** The registry that made the claim. */
  registry: string;
  /** Where it answered, so a verifier can fetch the card that makes the head checkable. */
  url: string;
  /** The signed tree head this entry is in. */
  tree_head: string;
  tree_size: number;
  root: string;
  index: number;
  entry: LogEntry;
  /** The audit path from the entry to `root`. */
  audit_path: string[];
}

/**
 * Two registries, each with a signed head that covers a registration of the same DID.
 *
 * This is the whole point: not "a monitor says they disagree" but "here are two signed
 * statements, each verifiable on its own, that cannot both be true".
 */
export interface EquivocationProof {
  type: typeof EQUIVOCATION_PROOF_TYPE;
  did: string;
  claims: [LogClaim, LogClaim];
}

export interface EquivocationVerdict {
  valid: boolean;
  did: string | null;
  /** The two registries, when the proof verifies. */
  registries: string[];
  /**
   * Whether each claim's registration was authorised by a key the DID holds, checked against the
   * card the verifier has for that DID from its home registry. A well-formed proof of two claims
   * the DID never authorised is a hostile registry's fabrication, and it refuses nothing: the trust
   * a verifier extends to a registry means "I accept registrations homed there", not "that registry
   * may refuse any DID in the ecosystem" (tenth pass, the equivocation veto).
   */
  authorised: boolean[];
  errors: string[];
}

/**
 * Check an equivocation proof on its own terms.
 *
 * Both heads are verified against the card of the registry that signed them (fetched from the
 * URL the claim names, or supplied by the caller), both entries are checked against those heads
 * with their audit paths, and the two entries have to be registrations of the same DID at two
 * different registries. Nothing here trusts the party that handed over the proof: it is two
 * signatures and two Merkle paths, or it is not evidence.
 */
/**
 * Does this possession proof authorise *this registry's* claim about this DID, against the card the
 * verifier holds?
 *
 * The proof has to name the DID, verify against a key in the card, and commit to the record the
 * claiming registry publishes: its passport hash, its credentials hash, its DID document hash, its
 * kind, its role, and the home the record names. Anything else - a proof signed by a card its own
 * registry minted, a proof for another passport, no proof at all - is a registration the DID did not
 * authorise, and it cannot be used to refuse anything (tenth pass).
 *
 * The home is the one that matters most. The proof is public material, so any registry on a trust
 * list can read it out of the DID's home record and publish it beside a record of its own. Without
 * the home comparison that copy authorises the copy's claim as surely as the original authorised
 * the original, which hands every trusted registry a veto over every DID for the price of one GET
 * and one write (eleventh pass). A statement the DID signed for home H says nothing about a claim
 * made by X, and `home_registry` is the member that says which registry it was signed for.
 */
async function possessionAuthorisesDID(options: {
  possession: string;
  did: string;
  /** The registry making the claim: the one whose record and entry are being checked. */
  registry: string;
  /** What that registry publishes about the record the proof is supposed to authorise. */
  record: {
    passportHash: string | null;
    credentialsHash: string;
    didDocumentHash: string | null;
    kind: string | null;
    issuerRole: string | null;
  };
  card: string | null;
}): Promise<boolean> {
  if (options.card === null) return false;
  const card = await verifyRegistryCard(options.card, options.did);
  if (!card.valid || card.card === null) return false;
  let statement: {
    did?: unknown;
    passport_hash?: unknown;
    credentials_hash?: unknown;
    did_document_hash?: unknown;
    kind?: unknown;
    issuer_role?: unknown;
    home_registry?: unknown;
    iat?: unknown;
  };
  let kid: unknown;
  try {
    const parts = options.possession.split(".");
    if (parts.length !== 3) return false;
    const header = JSON.parse(Buffer.from(parts[0] as string, "base64url").toString("utf8")) as { kid?: unknown };
    kid = header.kid;
    statement = JSON.parse(Buffer.from(parts[1] as string, "base64url").toString("utf8")) as typeof statement;
  } catch {
    return false;
  }
  if (typeof kid !== "string") return false;
  if (statement.did !== options.did) return false;
  // The statement has to commit to the facts this registry publishes about the record. A proof for
  // another passport, another document, another kind or another role is a proof about something
  // else, and a registry that publishes facts its copy of the proof does not cover is publishing a
  // registration the DID never authorised.
  if (statement.credentials_hash !== options.record.credentialsHash) return false;
  if (options.record.passportHash === null || statement.passport_hash !== options.record.passportHash) return false;
  if (options.record.didDocumentHash === null || statement.did_document_hash !== options.record.didDocumentHash) {
    return false;
  }
  if (options.record.kind === null || statement.kind !== options.record.kind) return false;
  if ((statement.issuer_role ?? null) !== (options.record.issuerRole ?? null)) return false;
  // And it has to have been signed for this registry. A statement naming no home was signed for
  // whoever asked first, so it distinguishes nobody; one naming another home is that home's.
  if (statement.home_registry !== options.registry) return false;
  let fragment: string;
  try {
    ({ fragment } = parseKeyId(kid));
  } catch {
    return false;
  }
  const at = typeof statement.iat === "number" && Number.isFinite(statement.iat) ? new Date(statement.iat * 1000) : new Date();
  const key = findKey(card.card.payload, fragment, { at });
  if (key === null) return false;
  try {
    await compactVerify(options.possession, publicJwkFromMultibase(key.public_key_multibase), { algorithms: ["EdDSA"] });
    return true;
  } catch {
    return false;
  }
}

/** The origin of a URL, or null when it does not parse: same origin means same service here. */
function originOf(url: string): string | null {
  try {
    return new URL(url).origin;
  } catch {
    return null;
  }
}

/**
 * How many outbound requests a sweep may make.
 *
 * Verification fetches: a claim's card and its registry record, twice over, for every proof a peer
 * sends. A peer that sends a page of proofs could therefore spend a whole sweep's worth of requests
 * on itself and leave every other peer unread. One budget, spent by everything that reaches out
 * during a sweep, bounds that without anyone having to reason about the arithmetic.
 */
export interface FetchBudget {
  remaining: number;
}

/** Spend one fetch from the budget, or report that there is none left. */
export function spendFetch(budget: FetchBudget | undefined): boolean {
  if (budget === undefined) return true;
  if (budget.remaining <= 0) return false;
  budget.remaining -= 1;
  return true;
}

export async function verifyEquivocationProof(
  proof: EquivocationProof,
  options: {
    /** Cards by registry DID, to avoid fetching them. */
    cards?: Record<string, string>;
    ca?: string | string[];
    timeoutMs?: number;
    now?: Date;
    /**
     * The registries whose word this verifier accepts: its anchors and the chain it walked. A
     * proof naming a registry outside this set proves nothing, because a stranger can write any
     * entry they like into their own log (SECURITY-REVIEW-2 1). Omit it only where the caller has
     * chosen the registries itself, which is what `seshat monitor` does with the ones it watches.
     */
    trustedRegistries?: Set<string> | string[];
    /**
     * The card this verifier holds for the DID, from the registry that DID names as its home. The
     * claim's possession proof has to verify against a key in it, or the claim is not evidence.
     * Omitted means "this verifier has no card for the DID", and then no claim is authorised.
     */
    didCardFor?: (homeRegistryDid: string) => Promise<string | null>;
    /**
     * The URL this verifier has configured for each registry it watches, by DID.
     *
     * A proof names the URL its claims live at, and that URL is fetched. Left unchecked, a proof
     * could name any address on any network and make the verifier request it - the classic SSRF,
     * with the verifier as the unwitting client. So a claim is fetched only from the origin
     * configured here for that registry DID, and a claim for a registry this verifier does not
     * watch is not fetched at all: it can still verify if the caller supplies the card.
     */
    registryOrigins?: ReadonlyMap<string, string>;
    /** The sweep's remaining outbound fetches; spent by every request this check makes. */
    budget?: FetchBudget;
  } = {},
): Promise<EquivocationVerdict> {
  const errors: string[] = [];
  const registries: string[] = [];
  const authorised: boolean[] = [];
  if (proof === null || typeof proof !== "object" || proof.type !== EQUIVOCATION_PROOF_TYPE) {
    return { valid: false, did: null, registries: [], authorised: [], errors: [`the proof is not an ${EQUIVOCATION_PROOF_TYPE}`] };
  }
  if (!Array.isArray(proof.claims) || proof.claims.length !== 2) {
    return { valid: false, did: proof.did ?? null, registries: [], authorised: [], errors: ["a proof needs exactly two claims"] };
  }
  if (typeof proof.did !== "string" || !isDidSeshat(proof.did)) {
    return { valid: false, did: null, registries: [], authorised: [], errors: ["the proof names no did:seshat subject"] };
  }

  for (const [position, claim] of proof.claims.entries()) {
    const label = `claim ${position + 1}`;
    if (claim === null || typeof claim !== "object") {
      errors.push(`${label} is not an object`);
      continue;
    }
    if (typeof claim.registry !== "string" || !isDidSeshat(claim.registry)) {
      errors.push(`${label} names no registry DID`);
      continue;
    }
    if (typeof claim.url !== "string" || !/^https?:\/\//.test(claim.url)) {
      errors.push(`${label} names no registry URL`);
      continue;
    }
    // Where the claim says it lives is not where it may be fetched from. Only the origin this
    // verifier configured for that registry is allowed, and only for a registry it watches.
    if (options.registryOrigins !== undefined) {
      const configured = options.registryOrigins.get(claim.registry);
      const claimOrigin = originOf(claim.url);
      const configuredOrigin = configured === undefined ? null : originOf(configured);
      if (claimOrigin === null || configuredOrigin === null || claimOrigin !== configuredOrigin) {
        errors.push(`${label}: the claim's URL is not the origin configured for ${claim.registry}, so it is not fetched`);
        continue;
      }
    }
    if (claim.entry?.did !== proof.did) {
      errors.push(`${label} is about ${String(claim.entry?.did)}, not ${proof.did}`);
      continue;
    }
    if (claim.entry?.type !== "registration") {
      errors.push(`${label} is a ${String(claim.entry?.type)} entry, and only registrations can equivocate about a home`);
      continue;
    }
    if (claim.entry?.registry !== claim.registry) {
      errors.push(`${label} was logged by ${String(claim.entry?.registry)}, not ${claim.registry}`);
      continue;
    }

    let card = options.cards?.[claim.registry];
    if (card === undefined) {
      if (!spendFetch(options.budget)) {
        errors.push(`${label}: the outbound fetch budget for this sweep is spent, so this claim was not checked`);
        continue;
      }
      try {
        const response = await httpRequest(`${claim.url.replace(/\/+$/, "")}/card`, {
          accept: "application/json",
          maxRedirects: 0,
          ...(options.ca !== undefined ? { ca: options.ca } : {}),
          ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
        });
        if (response.status !== 200) {
          errors.push(`${label}: ${claim.url}/card answered ${response.status}`);
          continue;
        }
        const parsed = JSON.parse(response.body) as { c1_credential?: unknown };
        if (typeof parsed.c1_credential !== "string") {
          errors.push(`${label}: ${claim.url}/card returned no C1 credential`);
          continue;
        }
        card = parsed.c1_credential;
      } catch (error) {
        errors.push(`${label}: could not fetch the card at ${claim.url}: ${error instanceof Error ? error.message : "?"}`);
        continue;
      }
    }

    const trusted =
      options.trustedRegistries === undefined
        ? null
        : options.trustedRegistries instanceof Set
          ? options.trustedRegistries
          : new Set(options.trustedRegistries);
    if (trusted !== null && !trusted.has(claim.registry)) {
      errors.push(
        `${label}: ${claim.registry} is not a registry this verifier accepts, so its log entry is its own word and proves nothing`,
      );
      continue;
    }

    const cardVerdict = await verifyRegistryCard(card, claim.registry);
    if (!cardVerdict.valid) {
      errors.push(`${label}: the card at ${claim.url} does not verify: ${cardVerdict.errors.join("; ")}`);
      continue;
    }

    const headVerdict = await verifyTreeHead({
      head: claim.tree_head,
      issuerCard: card,
      expectedIssuer: claim.registry,
      ...(options.now ? { now: options.now } : {}),
    });
    if (!headVerdict.valid) {
      errors.push(`${label}: the tree head does not verify: ${headVerdict.errors.join("; ")}`);
      continue;
    }
    if (headVerdict.treeSize !== claim.tree_size || headVerdict.root !== claim.root) {
      errors.push(`${label}: the claim's tree_size/root are not the ones its signed head states`);
      continue;
    }

    const leaf = leafHash(claim.entry);
    if (
      !verifyInclusion({
        index: claim.index,
        size: claim.tree_size as number,
        leaf,
        path: Array.isArray(claim.audit_path) ? claim.audit_path : [],
        root: claim.root,
      })
    ) {
      errors.push(`${label}: the entry is not in the tree that head covers`);
      continue;
    }

    // The entry has to correspond to a registration the registry actually holds: fetch the record
    // and require the hashes to agree. Without this a log entry is a statement about itself, and
    // anybody can write one saying they registered somebody else's DID (SECURITY-REVIEW-2 1).
    try {
      if (!spendFetch(options.budget)) {
        errors.push(`${label}: the outbound fetch budget for this sweep is spent, so the registration was not checked`);
        continue;
      }
      const response = await httpRequest(
        `${claim.url.replace(/\/+$/, "")}/registry/${encodeURIComponent(proof.did)}`,
        {
          maxRedirects: 0,
          accept: "application/json",
          ...(options.ca !== undefined ? { ca: options.ca } : {}),
          ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
        },
      );
      if (response.status !== 200) {
        errors.push(
          `${label}: ${claim.url} holds no record for ${proof.did} (it answered ${response.status}), so the log entry is not a registration`,
        );
        continue;
      }
      const record = JSON.parse(response.body) as {
        credentials_hash?: unknown;
        passport_hash?: unknown;
        did_document_hash?: unknown;
        kind?: unknown;
        issuer_role?: unknown;
        home_registry?: unknown;
        possession?: unknown;
        did_document?: { seshat_possession?: unknown } | null;
      };
      if (typeof record.credentials_hash !== "string" || record.credentials_hash !== claim.entry.credentials_hash) {
        errors.push(
          `${label}: the record ${claim.url} holds for ${proof.did} is not the registration this entry describes`,
        );
        continue;
      }
      const recordedHome = typeof record.home_registry === "string" ? record.home_registry : claim.registry;
      if (recordedHome !== (claim.entry.home_registry ?? claim.registry)) {
        errors.push(`${label}: the record's home registry is ${recordedHome}, not the one the entry names`);
        continue;
      }
      // Was this registration authorised by a key the DID holds? The possession proof travels with
      // the record, and the card to check it against is the one this verifier holds for the DID from
      // its home - never the claim's own registry, which is the party being doubted.
      const possession =
        typeof record.possession === "string"
          ? record.possession
          : record.did_document !== null &&
              typeof record.did_document === "object" &&
              typeof record.did_document.seshat_possession === "string"
            ? record.did_document.seshat_possession
            : null;
      const claimAuthorised =
        possession !== null && options.didCardFor !== undefined
          ? await possessionAuthorisesDID({
              possession,
              did: proof.did,
              registry: claim.registry,
              record: {
                passportHash: typeof record.passport_hash === "string" ? record.passport_hash : null,
                credentialsHash: record.credentials_hash,
                didDocumentHash: typeof record.did_document_hash === "string" ? record.did_document_hash : null,
                kind: typeof record.kind === "string" ? record.kind : null,
                issuerRole: typeof record.issuer_role === "string" ? record.issuer_role : null,
              },
              card: await options.didCardFor(recordedHome),
            })
          : false;
      authorised.push(claimAuthorised);
    } catch (error) {
      errors.push(
        `${label}: could not read ${claim.url}/registry/<did>: ${error instanceof Error ? error.message : "?"}`,
      );
      continue;
    }

    if (!registries.includes(claim.registry)) registries.push(claim.registry);
  }

  if (errors.length === 0 && registries.length !== 2) {
    errors.push("both claims are from the same registry, which is not equivocation: it is one registry's log");
  }
  if (errors.length === 0) {
    const homes = proof.claims.map((claim) => claim.entry.home_registry ?? claim.registry);
    if (homes[0] === homes[1]) {
      errors.push(`both registries logged ${proof.did} as homed at ${String(homes[0])}, so they agree`);
    }
  }

  // Every claim that reached the end of the loop has an entry in `authorised`; a claim that failed
  // earlier is not a claim at all, so it is not authorised either.
  while (authorised.length < proof.claims.length) authorised.push(false);
  return { valid: errors.length === 0, did: proof.did, registries, authorised, errors };
}

// ---------------------------------------------------------------------------
// The monitor
// ---------------------------------------------------------------------------

export interface MonitoredRegistry {
  did: string;
  url: string;
  treeSize: number;
  root: string;
  head: string;
  issuedAt: string | null;
  entries: number;
}

export interface MonitorObservation {
  did: string;
  registries: string[];
  reason: string;
}

export interface MonitorResult {
  checked: MonitoredRegistry[];
  /** Proofs whose registrations both verify against the DID's independently supplied card. */
  findings: EquivocationProof[];
  /** Conflicting registration entries that do not yet establish authorization by the DID. */
  observations: MonitorObservation[];
  errors: string[];
  /**
   * What this monitor saw, to pass back in as `previous` next time: it is how append-only is
   * checked, since there is no compact consistency proof.
   */
  state: Map<string, { treeSize: number; root: string; leafHashes: string[] }>;
}

export interface MonitorOptions {
  /** The registries to compare. Usually the ones on your trust list. */
  registries: LogRegistry[];
  /** Subject cards from the operator's independent source, never from the claimant being checked. */
  didCards?: Record<string, string>;
  ca?: string | string[];
  timeoutMs?: number;
  now?: Date;
  /** What the previous run saw, per registry DID. A registry that dropped or rewrote an entry is reported. */
  previous?: Map<string, { treeSize: number; root: string; leafHashes: string[] }>;
  /**
   * How many entries this monitor will read from one registry. Default 50 000. A log past it is
   * refused by name, because reading it means holding it in memory.
   */
  maxLogEntries?: number;
}

interface FetchedLog {
  registry: LogRegistry;
  head: string;
  treeSize: number;
  root: string;
  issuedAt: string | null;
  entries: LogEntry[];
  leafHashes: string[];
}

async function fetchLog(registry: LogRegistry, options: MonitorOptions): Promise<FetchedLog> {
  const base = registry.url.replace(/\/+$/, "");
  const transport = {
    accept: "application/json",
    ...(options.ca !== undefined ? { ca: options.ca } : {}),
    ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
  };
  const cardResponse = await httpRequest(`${base}/card`, transport);
  if (cardResponse.status !== 200) throw new PassportError(`${base}/card answered ${cardResponse.status}`);
  const card = JSON.parse(cardResponse.body) as { c1_credential?: unknown };
  if (typeof card.c1_credential !== "string") throw new PassportError(`${base}/card returned no C1 credential`);

  // `/log` is paged, so a monitor walks it instead of asking for one unbounded body. The cap is
  // the monitor's own: a log past it is refused by name rather than swallowed into memory
  // (SECURITY-REVIEW-PRIVACY-DOS 3).
  const maxEntries = options.maxLogEntries ?? 50_000;
  const pageSize = 1000;
  const entries: LogEntry[] = [];
  let head: string | null = null;
  for (let from = 0; ; ) {
    const logResponse = await httpRequest(`${base}/log?from=${from}&count=${pageSize}`, transport);
    if (logResponse.status !== 200) throw new PassportError(`${base}/log answered ${logResponse.status}`);
    const body = JSON.parse(logResponse.body) as {
      tree_size?: unknown;
      root?: unknown;
      head?: unknown;
      entries?: unknown;
      more?: unknown;
    };
    if (typeof body.head !== "string" || !Array.isArray(body.entries)) {
      throw new PassportError(`${base}/log did not answer with a head and entries`);
    }
    if (head !== null && head !== body.head) {
      throw new PassportError(`${base}/log changed its signed head while this monitor was reading it`);
    }
    head = body.head;
    for (const item of body.entries) {
      const record = item as { entry?: LogEntry };
      if (!record || typeof record !== "object" || record.entry === undefined) {
        throw new PassportError(`${base}/log returned an entry it could not describe`);
      }
      entries.push(record.entry);
    }
    if (entries.length > maxEntries) {
      throw new PassportError(
        `${base}/log holds more than ${maxEntries} entries, which is this monitor's limit: raise maxLogEntries to read it`,
      );
    }
    if (body.more !== true) break;
    if (body.entries.length === 0) throw new PassportError(`${base}/log said there was more and returned nothing`);
    from = entries.length;
  }
  if (head === null) throw new PassportError(`${base}/log did not answer with a head and entries`);
  const body = { head, entries };

  const headVerdict = await verifyTreeHead({
    head: body.head,
    issuerCard: card.c1_credential,
    expectedIssuer: registry.did,
    ...(options.now ? { now: options.now } : {}),
  });
  if (!headVerdict.valid) {
    throw new PassportError(`${base}/log's head does not verify: ${headVerdict.errors.join("; ")}`);
  }
  const leafHashes = entries.map((entry) => leafHash(entry));
  const root = merkleRoot(leafHashes);
  if (root !== headVerdict.root || entries.length !== headVerdict.treeSize) {
    // The registry served entries that do not hash to the head it signed. Either it is broken or
    // it is showing this monitor a different log from the one it signed, and both are findings.
    throw new PassportError(
      `${base}/log does not hash to its own signed head: ${entries.length} entries give ${root.slice(0, 16)}…, the head says ${String(headVerdict.treeSize)} entries and ${String(headVerdict.root).slice(0, 16)}…`,
    );
  }

  return {
    registry,
    head: body.head,
    treeSize: headVerdict.treeSize as number,
    root,
    issuedAt: headVerdict.issuedAt,
    entries,
    leafHashes,
  };
}

/**
 * Read the logs of several registries, check each one against its own signed head, and produce
 * a proof for every DID that more than one of them claims.
 *
 * The monitor trusts nothing it is told: a log that does not hash to the head it served is an
 * error, not a finding, because a registry that cannot show a consistent log has not shown
 * anything at all.
 */
export async function monitorRegistries(options: MonitorOptions): Promise<MonitorResult> {
  const errors: string[] = [];
  const logs: FetchedLog[] = [];
  for (const registry of options.registries) {
    try {
      logs.push(await fetchLog(registry, options));
    } catch (error) {
      errors.push(`${registry.did}: ${error instanceof Error ? error.message : "?"}`);
    }
  }

  const state = new Map<string, { treeSize: number; root: string; leafHashes: string[] }>();
  for (const log of logs) {
    state.set(log.registry.did, { treeSize: log.treeSize, root: log.root, leafHashes: log.leafHashes });

    // Append-only, checked against what this monitor saw last time: the old log must be a prefix
    // of the new one. A registry that rewrote an entry it already published is caught here.
    const previous = options.previous?.get(log.registry.did);
    if (previous) {
      if (previous.treeSize > log.treeSize) {
        errors.push(
          `${log.registry.did}: the log went backwards, from ${previous.treeSize} entries to ${log.treeSize}`,
        );
      } else {
        const changed = previous.leafHashes.findIndex((leaf, index) => log.leafHashes[index] !== leaf);
        if (changed !== -1) {
          errors.push(
            `${log.registry.did}: entry ${changed} changed since this monitor last read the log, so it is not append-only`,
          );
        }
      }
    }
  }

  // Where every registry says each DID lives. A DID in two logs is the thing this is for.
  const claims = new Map<string, { log: FetchedLog; index: number }[]>();
  for (const log of logs) {
    log.entries.forEach((entry, index) => {
      if (entry.type !== "registration") return;
      const list = claims.get(entry.did) ?? [];
      list.push({ log, index });
      claims.set(entry.did, list);
    });
  }

  const findings: EquivocationProof[] = [];
  const observations: MonitorObservation[] = [];
  const trustedRegistries = new Set(options.registries.map((registry) => registry.did));
  for (const [did, found] of claims) {
    // The current registration is the last for a DID in a registry's log, not its first.
    const byRegistry = new Map(found.map((claim) => [claim.log.registry.did, claim]));
    if (byRegistry.size < 2) continue;
    const registries = [...byRegistry.keys()];
    const card = options.didCards?.[did];
    if (typeof card !== "string") {
      observations.push({ did, registries, reason: "no independently supplied subject card; registration authorization was not checked" });
      continue;
    }
    const [first, second] = [...byRegistry.values()] as [{ log: FetchedLog; index: number }, { log: FetchedLog; index: number }];
    const candidate: EquivocationProof = { type: EQUIVOCATION_PROOF_TYPE, did, claims: [claimOf(first), claimOf(second)] };
    const verdict = await verifyEquivocationProof(candidate, {
      trustedRegistries,
      // This monitor fetched these logs from the endpoints it was configured with, so those are
      // the only origins a claim may name. A proof that points elsewhere is refused unfetched.
      registryOrigins: new Map(options.registries.map((entry) => [entry.did, entry.url])),
      didCardFor: async () => card,
      ca: options.ca,
      timeoutMs: options.timeoutMs,
      now: options.now,
    });
    if (verdict.valid && verdict.authorised.length === 2 && verdict.authorised.every(Boolean)) {
      findings.push(candidate);
    } else {
      observations.push({ did, registries, reason: "both registrations could not be verified as authorized by the subject" });
    }
  }

  return {
    checked: logs.map((log) => ({
      did: log.registry.did,
      url: log.registry.url,
      treeSize: log.treeSize,
      root: log.root,
      head: log.head,
      issuedAt: log.issuedAt,
      entries: log.entries.length,
    })),
    findings,
    observations,
    errors,
    state,
  };
}

function claimOf(found: { log: FetchedLog; index: number }): LogClaim {
  return {
    registry: found.log.registry.did,
    url: found.log.registry.url,
    tree_head: found.log.head,
    tree_size: found.log.treeSize,
    root: found.log.root,
    index: found.index,
    entry: found.log.entries[found.index] as LogEntry,
    audit_path: auditPath(found.index, found.log.leafHashes),
  };
}

// ---------------------------------------------------------------------------
// What a verifier does with the evidence
// ---------------------------------------------------------------------------

export interface EquivocationCheckResult {
  checks: { id: string; status: "pass" | "fail" | "skipped"; detail: string }[];
  /** True when a proof that verifies names this DID: the passport must be refused. */
  refused: boolean;
  verdicts: EquivocationVerdict[];
}

/**
 * Check the equivocation evidence a verifier was handed, about one DID.
 *
 * Three answers, and the difference between them matters: no evidence is `skipped` (the verifier
 * did not check, and says so); evidence that verifies about another DID is `pass`; evidence that
 * verifies about *this* DID is a failure, and the passport does not pass. Evidence that does not
 * verify is `skipped` with the reasons, because a proof that does not check out is not a finding.
 */
export async function checkEquivocationEvidence(options: {
  subjectDid: string;
  proofs: EquivocationProof[];
  /** The registries whose word this verifier accepts; see `verifyEquivocationProof`. */
  trustedRegistries?: Set<string> | string[];
  cards?: Record<string, string>;
  ca?: string | string[];
  timeoutMs?: number;
  now?: Date;
  /**
   * The card this verifier holds for the DID, from the registry the DID names as its home. A claim
   * only counts when its possession proof verifies against a key in it. Omitted means no claim can
   * be authorised, so no proof refuses anything - the check says it could not check, rather than
   * handing a hostile registry a veto (tenth pass).
   */
  didCardFor?: (homeRegistryDid: string) => Promise<string | null>;
  /** The URL configured for each registry this verifier knows, by DID: a claim is fetched only from it. */
  registryOrigins?: ReadonlyMap<string, string>;
}): Promise<EquivocationCheckResult> {
  if (options.proofs.length === 0) {
    return {
      checks: [
        {
          id: "equivocation",
          status: "skipped",
          detail:
            "no equivocation evidence was supplied, so this verifier did not check whether another registry claims the same DID",
        },
      ],
      refused: false,
      verdicts: [],
    };
  }

  const verdicts: EquivocationVerdict[] = [];
  for (const proof of options.proofs) {
    verdicts.push(
      await verifyEquivocationProof(proof, {
        ...(options.trustedRegistries !== undefined ? { trustedRegistries: options.trustedRegistries } : {}),
        ...(options.didCardFor !== undefined ? { didCardFor: options.didCardFor } : {}),
        ...(options.registryOrigins !== undefined ? { registryOrigins: options.registryOrigins } : {}),
        ...(options.cards ? { cards: options.cards } : {}),
        ...(options.ca !== undefined ? { ca: options.ca } : {}),
        ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
        ...(options.now ? { now: options.now } : {}),
      }),
    );
  }

  const aboutThisDid = verdicts.filter((verdict) => verdict.valid && verdict.did === options.subjectDid);
  // Only a claim the DID itself authorised can refuse its passport. A registry can mint a card for
  // any DID and register it, so an unauthorised claim is that registry's word against the DID's key,
  // and the key is what counts.
  const authorisedAboutThisDid = aboutThisDid.filter((verdict) => verdict.authorised.every(Boolean));
  if (aboutThisDid.length > 0 && authorisedAboutThisDid.length === 0) {
    // Say which of the two it is. "No claim is authorised" and "one claim is authorised and the
    // other was signed for somewhere else" are different facts, and an operator reading the check
    // needs to know which one they have (eleventh pass).
    const someAuthorised = aboutThisDid.some((verdict) => verdict.authorised.some(Boolean));
    const detail = someAuthorised
      ? `${options.subjectDid} is logged at more than one registry (${(aboutThisDid[0]?.registries ?? []).join(" and ")}), but at least one claim is not signed by a key this DID holds for the registry making it, so it is not evidence of equivocation`
      : `${options.subjectDid} is logged at more than one registry (${(aboutThisDid[0]?.registries ?? []).join(" and ")}), but no claim is signed by a key this DID holds${options.didCardFor === undefined ? ": this verifier holds no card for it from a registry it trusts" : ", so this verifier cannot treat the claim as evidence"}`;
    return {
      checks: [{ id: "equivocation", status: "skipped", detail }],
      refused: false,
      verdicts,
    };
  }
  if (authorisedAboutThisDid.length > 0) {
    const registries = authorisedAboutThisDid[0]?.registries ?? [];
    return {
      checks: [
        {
          id: "equivocation",
          status: "fail",
          detail: `${options.subjectDid} is registered as homed at more than one registry (${registries.join(" and ")}), and both registrations are signed into their logs: this DID has two homes, so neither answer can be relied on`,
        },
      ],
      refused: true,
      verdicts,
    };
  }

  const valid = verdicts.filter((verdict) => verdict.valid);
  if (valid.length > 0) {
    return {
      checks: [
        {
          id: "equivocation",
          status: "pass",
          detail: `${valid.length} equivocation proof(s) verified; none concerns ${options.subjectDid}`,
        },
      ],
      refused: false,
      verdicts,
    };
  }

  return {
    checks: [
      {
        id: "equivocation",
        status: "skipped",
        detail: `the ${verdicts.length} proof(s) supplied did not verify, so they are not evidence: ${verdicts
          .flatMap((verdict) => verdict.errors)
          .join("; ")}`,
      },
    ],
    refused: false,
    verdicts,
  };
}
