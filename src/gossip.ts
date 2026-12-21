// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

import { CompactSign, compactVerify, decodeJwt, decodeProtectedHeader } from "jose";
import { canonicalize } from "./canonical.js";
import { isDidSeshat, keyIdFor, parseKeyId, publicJwkFromMultibase, roleOfFragment } from "./didseshat.js";
import { PassportError } from "./issue.js";
import { signingKey } from "./keys.js";
import { TREE_HEAD_TYPE, verifyEquivocationProof, verifyTreeHead, type EquivocationProof, type EquivocationVerdict, type FetchBudget } from "./log.js";
import { verifyRegistryCard } from "./registry-card.js";
import { isDateSeconds } from "./time.js";
import type { AgentIdentity } from "./types.js";

export const GOSSIP_HEAD_REPORT_TYPE = "seshat-gossip-head+jws";
const MAX_HEAD_CHARS = 8192;
const MAX_SIGNATURE_CHARS = 16_384;
const fields = ["registry", "tree_size", "root", "head", "observed_at", "observer", "anchored", "signature"] as const;

export interface GossipHeadReport {
  registry: string;
  tree_size: number;
  root: string;
  head: string;
  observed_at: string;
  observer: string;
  /** The observer's statement, never a trust decision for the receiver. */
  anchored: boolean;
  signature: string;
}

export interface GossipPeerKey {
  did: string;
  /** Key fragment, without the DID or #. */
  keyId: string;
  publicKeyMultibase: string;
}

export type GossipHeadVerdict =
  | { valid: true; anchoredByReceiver: boolean; report: Readonly<GossipHeadReport>; errors: [] }
  | { valid: false; anchoredByReceiver: false; report: null; errors: string[] };

function readHead(head: string): Pick<GossipHeadReport, "registry" | "tree_size" | "root" | "head"> {
  if (typeof head !== "string" || head.length > MAX_HEAD_CHARS) throw new PassportError("the tree head is missing or too large");
  const claims = decodeJwt(head);
  const protectedHeader = decodeProtectedHeader(head);
  const { did, fragment } = parseKeyId(protectedHeader.kid ?? "");
  if (protectedHeader.alg !== "EdDSA" || roleOfFragment(fragment) !== "verification" || did !== claims.iss ||
      claims.typ !== TREE_HEAD_TYPE || typeof claims.tree_size !== "number" || !Number.isSafeInteger(claims.tree_size) ||
      claims.tree_size < 0 || typeof claims.root !== "string" || !/^[0-9a-f]{64}$/.test(claims.root) || !isDateSeconds(claims.iat)) {
    throw new PassportError("the tree head does not name a registry verification key, size, root and issuance time");
  }
  return { registry: did, tree_size: claims.tree_size, root: claims.root, head };
}

async function checkAnchor(head: string, registry: string, card: string, now?: Date): Promise<void> {
  const anchor = await verifyRegistryCard(card, registry);
  if (!anchor.valid) throw new PassportError("the independently configured registry card is invalid");
  const verdict = await verifyTreeHead({ head, issuerCard: card, expectedIssuer: registry, now });
  if (!verdict.valid) throw new PassportError(`the head did not verify against the receiver's registry anchor: ${verdict.errors.join("; ")}`);
}

/** Sign one observation. An anchor is optional, but a supplied bad anchor never downgrades to unanchored. */
export async function signGossipHeadReport(options: {
  observer: AgentIdentity;
  head: string;
  observedAt?: Date;
  /** An independently configured registry C1. Omit to report an unanchored observation. */
  registryCard?: string;
}): Promise<GossipHeadReport> {
  const head = readHead(options.head);
  const observed = options.observedAt ?? new Date();
  if (!isDidSeshat(options.observer.did)) throw new PassportError("the observer must name a did:seshat DID");
  if (options.registryCard !== undefined) await checkAnchor(head.head, head.registry, options.registryCard, observed);
  const body: Omit<GossipHeadReport, "signature"> = {
    ...head, observed_at: observed.toISOString(), observer: options.observer.did, anchored: options.registryCard !== undefined,
  };
  const key = options.observer.keys.verification;
  if (key.role !== "verification" || roleOfFragment(key.keyId) !== "verification") throw new PassportError("a report needs an observer verification key");
  const signature = await new CompactSign(new TextEncoder().encode(canonicalize(body)))
    .setProtectedHeader({ alg: "EdDSA", typ: GOSSIP_HEAD_REPORT_TYPE, kid: keyIdFor(options.observer.did, key.keyId) })
    .sign(await signingKey(key));
  return { ...body, signature };
}

/** Authenticate a configured peer, then check the registry head with an independent local anchor. */
export async function verifyGossipHeadReport(report: unknown, options: {
  peer: GossipPeerKey;
  /** The receiver's watch list. A null card admits observations but cannot establish a conflict. */
  watch: ReadonlyMap<string, string | null>;
  now?: Date;
}): Promise<GossipHeadVerdict> {
  try {
    if (report === null || typeof report !== "object" || Array.isArray(report)) throw new PassportError("a head report must be an object");
    const body = report as GossipHeadReport;
    if (Object.keys(body).length !== fields.length || fields.some((field) => !Object.hasOwn(body, field))) {
      throw new PassportError("a head report must contain only its declared fields");
    }
    if (!isDidSeshat(body.registry) || !options.watch.has(body.registry)) throw new PassportError("this monitor does not watch the reported registry");
    if (body.observer !== options.peer.did || !isDidSeshat(body.observer) || roleOfFragment(options.peer.keyId) !== "verification") {
      throw new PassportError("the observer is not the configured peer");
    }
    if (typeof body.anchored !== "boolean" || typeof body.observed_at !== "string" || body.observed_at.length > 30 ||
        !Number.isFinite(Date.parse(body.observed_at)) || new Date(body.observed_at).toISOString() !== body.observed_at ||
        typeof body.signature !== "string" || body.signature.length > MAX_SIGNATURE_CHARS) {
      throw new PassportError("a head report needs a signed anchor label and observation timestamp");
    }
    // Copy only the signed fields before the first await; a caller cannot change the object while
    // verification runs and have different bytes accepted by the receiver.
    const snapshot = { ...body };
    const head = readHead(snapshot.head);
    if (head.registry !== snapshot.registry || head.root !== snapshot.root || head.tree_size !== snapshot.tree_size) {
      throw new PassportError("the report's registry, size or root does not match the carried head");
    }
    const { signature, ...statement } = snapshot;
    const signed = await compactVerify(signature, publicJwkFromMultibase(options.peer.publicKeyMultibase), { algorithms: ["EdDSA"] });
    if (signed.protectedHeader.typ !== GOSSIP_HEAD_REPORT_TYPE || signed.protectedHeader.kid !== keyIdFor(options.peer.did, options.peer.keyId) ||
        new TextDecoder().decode(signed.payload) !== canonicalize(statement)) {
      throw new PassportError("the report signature does not cover this observation under the configured peer key ID");
    }
    const card = options.watch.get(snapshot.registry);
    if (typeof card === "string") await checkAnchor(snapshot.head, snapshot.registry, card, options.now);
    return { valid: true, report: Object.freeze(snapshot), anchoredByReceiver: typeof card === "string", errors: [] };
  } catch (error) {
    return { valid: false, report: null, anchoredByReceiver: false, errors: [error instanceof Error ? error.message : "invalid head report"] };
  }
}

// ---------------------------------------------------------------------------
// Equivocation proofs (SPEC §16.6)
// ---------------------------------------------------------------------------

export const GOSSIP_EQUIVOCATION_REPORT_TYPE = "seshat-gossip-equivocation+jws";
const MAX_PROOF_CHARS = 512 * 1024;
const proofFields = ["proof", "subject", "observed_at", "observer", "signature"] as const;

/**
 * One monitor telling another about a proven equivocation.
 *
 * A head report is an observation; this carries the evidence itself, which is why it may be
 * relayed: every receiver re-checks the proof against its own anchors and its own cards, so the
 * carrier is never part of what a verifier trusts.
 */
export interface GossipEquivocationReport {
  proof: EquivocationProof;
  /** The DID the proof is about, repeated outside it so a receiver can filter without parsing. */
  subject: string;
  observed_at: string;
  observer: string;
  signature: string;
}

export interface GossipEquivocationVerdict {
  valid: boolean;
  report: Readonly<GossipEquivocationReport> | null;
  /** The proof as this receiver checked it, with its own anchors and cards. */
  proof: EquivocationVerdict | null;
  errors: string[];
}

/**
 * Sign a proof this monitor has verified.
 *
 * The proof is checked first, with the signer's own trust: a monitor signs what it checked, and
 * forwarding a proof nobody verified would make this monitor the carrier of somebody else's claim.
 */
export async function signGossipEquivocationReport(options: {
  observer: AgentIdentity;
  proof: EquivocationProof;
  cards?: Record<string, string>;
  trustedRegistries?: Set<string> | string[];
  didCardFor?: (homeRegistryDid: string) => Promise<string | null>;
  /** The URL configured for each watched registry, by DID: a claim is fetched only from it. */
  registryOrigins?: ReadonlyMap<string, string>;
  observedAt?: Date;
}): Promise<GossipEquivocationReport> {
  if (!isDidSeshat(options.observer.did)) throw new PassportError("the observer must name a did:seshat DID");
  if (JSON.stringify(options.proof ?? null).length > MAX_PROOF_CHARS) throw new PassportError("the proof is too large to gossip");
  const verdict = await verifyEquivocationProof(options.proof, {
    ...(options.cards !== undefined ? { cards: options.cards } : {}),
    ...(options.trustedRegistries !== undefined ? { trustedRegistries: options.trustedRegistries } : {}),
    ...(options.didCardFor !== undefined ? { didCardFor: options.didCardFor } : {}),
    ...(options.registryOrigins !== undefined ? { registryOrigins: options.registryOrigins } : {}),
    now: options.observedAt ?? new Date(),
  });
  if (!verdict.valid) throw new PassportError(`the proof does not verify, so this monitor will not sign it: ${verdict.errors.join("; ")}`);
  if (verdict.authorised.length !== 2 || !verdict.authorised.every(Boolean)) {
    throw new PassportError("the proof is not authorised by the DID's own key at both registries, so it is not evidence");
  }
  const key = options.observer.keys.verification;
  if (key.role !== "verification" || roleOfFragment(key.keyId) !== "verification") {
    throw new PassportError("a report needs an observer verification key");
  }
  const body = {
    proof: options.proof,
    subject: verdict.did as string,
    observed_at: (options.observedAt ?? new Date()).toISOString(),
    observer: options.observer.did,
  };
  const signature = await new CompactSign(new TextEncoder().encode(canonicalize(body)))
    .setProtectedHeader({ alg: "EdDSA", typ: GOSSIP_EQUIVOCATION_REPORT_TYPE, kid: keyIdFor(options.observer.did, key.keyId) })
    .sign(await signingKey(key));
  return { ...body, signature };
}

/**
 * Check a peer's equivocation report against this receiver's own trust.
 *
 * The sender's verification is not adopted: the proof is checked again with the receiver's cards,
 * its own registry anchors and its own card for the subject. A proof that verifies for the sender
 * and not for the receiver is not evidence for the receiver.
 */
export async function verifyGossipEquivocationReport(report: unknown, options: {
  peer: GossipPeerKey;
  cards?: Record<string, string>;
  trustedRegistries?: Set<string> | string[];
  didCardFor?: (homeRegistryDid: string) => Promise<string | null>;
  /** The URL configured for each watched registry, by DID: a claim is fetched only from it. */
  registryOrigins?: ReadonlyMap<string, string>;
  /** The sweep's remaining outbound fetches. */
  budget?: FetchBudget;
  now?: Date;
}): Promise<GossipEquivocationVerdict> {
  try {
    if (report === null || typeof report !== "object" || Array.isArray(report)) throw new PassportError("an equivocation report must be an object");
    const body = report as GossipEquivocationReport;
    if (Object.keys(body).length !== proofFields.length || proofFields.some((field) => !Object.hasOwn(body, field))) {
      throw new PassportError("an equivocation report must contain only its declared fields");
    }
    if (body.observer !== options.peer.did || !isDidSeshat(body.observer) || roleOfFragment(options.peer.keyId) !== "verification") {
      throw new PassportError("the observer is not the configured peer");
    }
    if (typeof body.subject !== "string" || !isDidSeshat(body.subject)) throw new PassportError("a report names no did:seshat subject");
    if (typeof body.observed_at !== "string" || body.observed_at.length > 30 || !Number.isFinite(Date.parse(body.observed_at)) ||
        new Date(body.observed_at).toISOString() !== body.observed_at) {
      throw new PassportError("a report needs an observation timestamp");
    }
    if (typeof body.signature !== "string" || body.signature.length > MAX_SIGNATURE_CHARS) throw new PassportError("a report needs a signature");
    if (body.proof === null || typeof body.proof !== "object" || JSON.stringify(body.proof).length > MAX_PROOF_CHARS) {
      throw new PassportError("a report carries no readable proof");
    }
    // Snapshot before the first await, so a caller cannot swap the object mid-verification.
    const snapshot: GossipEquivocationReport = {
      proof: JSON.parse(JSON.stringify(body.proof)) as EquivocationProof,
      subject: body.subject,
      observed_at: body.observed_at,
      observer: body.observer,
      signature: body.signature,
    };
    const { signature, ...statement } = snapshot;
    const signed = await compactVerify(signature, publicJwkFromMultibase(options.peer.publicKeyMultibase), { algorithms: ["EdDSA"] });
    if (signed.protectedHeader.typ !== GOSSIP_EQUIVOCATION_REPORT_TYPE ||
        signed.protectedHeader.kid !== keyIdFor(options.peer.did, options.peer.keyId) ||
        new TextDecoder().decode(signed.payload) !== canonicalize(statement)) {
      throw new PassportError("the report signature does not cover this proof under the configured peer key ID");
    }
    const verdict = await verifyEquivocationProof(snapshot.proof, {
      ...(options.cards !== undefined ? { cards: options.cards } : {}),
      ...(options.trustedRegistries !== undefined ? { trustedRegistries: options.trustedRegistries } : {}),
      ...(options.didCardFor !== undefined ? { didCardFor: options.didCardFor } : {}),
      ...(options.registryOrigins !== undefined ? { registryOrigins: options.registryOrigins } : {}),
      ...(options.budget !== undefined ? { budget: options.budget } : {}),
      ...(options.now !== undefined ? { now: options.now } : {}),
    });
    if (!verdict.valid) throw new PassportError(`the carried proof does not verify for this receiver: ${verdict.errors.join("; ")}`);
    if (verdict.did !== snapshot.subject) throw new PassportError("the report's subject is not the DID the proof is about");
    if (verdict.authorised.length !== 2 || !verdict.authorised.every(Boolean)) {
      throw new PassportError("the proof is not authorised by the DID's own key at both registries: a registry's claim about a DID it does not host is not evidence");
    }
    return { valid: true, report: Object.freeze(snapshot), proof: verdict, errors: [] };
  } catch (error) {
    return { valid: false, report: null, proof: null, errors: [error instanceof Error ? error.message : "invalid equivocation report"] };
  }
}
