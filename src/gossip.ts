// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

import { CompactSign, compactVerify, decodeJwt, decodeProtectedHeader } from "jose";
import { canonicalize } from "./canonical.js";
import { isDidSeshat, keyIdFor, parseKeyId, publicJwkFromMultibase, roleOfFragment } from "./didseshat.js";
import { PassportError } from "./issue.js";
import { signingKey } from "./keys.js";
import { TREE_HEAD_TYPE, verifyTreeHead } from "./log.js";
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
