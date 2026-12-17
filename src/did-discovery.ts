// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

import type { IncomingHttpHeaders } from "node:http";
import { checkDiscoveryDeadline, DiscoveryDeadlineExceeded } from "./discovery-deadline.js";
import { isDidSeshat, parseKeyId } from "./didseshat.js";
import { verifyDidDocument, type DidDocument } from "./didresolver.js";
import { findKey } from "./identity.js";
import { decodeLayerCredential } from "./issue.js";
import { checkPublishedRegistrationPossession, didDocumentHash } from "./registration.js";
import { verifyRegistryCard } from "./registry-card.js";

export type DiscoveryClaimStatus = "active" | "revoked" | "deactivated" | "unknown";

export interface DiscoveryClaimVerdict {
  verified: boolean;
  /** Status reported by the reached registry. This is not a status-list check. */
  status: DiscoveryClaimStatus;
  errors: string[];
}

function object(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : null;
}

function isHash(value: unknown): value is string {
  return typeof value === "string" && /^[0-9a-f]{64}$/.test(value);
}

/** Check one exact-DID claim. Never fetches a URL or proves a key belongs to a DID independently. */
export async function verifyDiscoveryClaim(input: {
  did: string;
  registry: string;
  record: unknown;
  card: unknown;
  resolution: unknown;
  now?: Date;
  shouldStop?: () => boolean;
}): Promise<DiscoveryClaimVerdict> {
  const checkpoint = () => checkDiscoveryDeadline(input.shouldStop);
  checkpoint();
  const record = object(input.record);
  const status: DiscoveryClaimStatus = record?.deactivated === true ? "deactivated" : record?.revoked === true ? "revoked"
    : record?.deactivated === false && record.revoked === false ? "active" : "unknown";
  const refuse = (message: string): DiscoveryClaimVerdict => ({ verified: false, status, errors: [message] });
  try {
    if (!isDidSeshat(input.did) || !isDidSeshat(input.registry) || record?.did !== input.did || record.did_document !== input.did) {
      return refuse("the record does not name the exact subject DID and its document");
    }
    if (record.home_registry !== input.registry) return refuse("the record does not name the reached registry as its home");
    if (typeof record.revoked !== "boolean" || typeof record.deactivated !== "boolean") return refuse("the record does not report a readable status");
    if (typeof record.possession !== "string" || !record.possession) return refuse("the record has no registration possession statement");
    const now = input.now ?? new Date();
    const registeredAt = new Date(typeof record.registered_at === "string" ? record.registered_at : NaN);
    if (!Number.isFinite(registeredAt.getTime()) || registeredAt.getTime() > now.getTime()) {
      return refuse("the record does not name a valid past registration time");
    }
    if ((record.kind !== "agent" && record.kind !== "issuer") ||
      (record.issuer_role !== null && typeof record.issuer_role !== "string") ||
      !isHash(record.passport_hash) || !isHash(record.credentials_hash)) {
      return refuse("the record is missing the registration fields signed by the subject");
    }

    const card = object(input.card);
    if (card?.did !== input.did || typeof card.c1_credential !== "string") return refuse("the card response does not name the exact subject DID");
    checkpoint();
    const cardVerdict = await verifyRegistryCard(card.c1_credential, input.did);
    checkpoint();
    if (!cardVerdict.valid || cardVerdict.card === null) return refuse(`the subject's card did not verify: ${cardVerdict.errors.join("; ")}`);
    const c1 = cardVerdict.card.payload;
    if (c1.did !== input.did || decodeLayerCredential(card.c1_credential).seshat.home_registry !== input.registry) {
      return refuse("the signed C1 does not name the exact subject DID and its reached home");
    }

    const resolution = object(input.resolution);
    const resolutionMetadata = object(resolution?.didResolutionMetadata);
    const documentMetadata = object(resolution?.didDocumentMetadata);
    const rawDoc = object(resolution?.didDocument);
    if (resolutionMetadata === null || resolutionMetadata.error !== undefined || documentMetadata === null || rawDoc?.id !== input.did) {
      return refuse("the resolution did not return a document for the exact subject DID");
    }
    if ((documentMetadata.deactivated !== undefined && typeof documentMetadata.deactivated !== "boolean") ||
      (documentMetadata.deactivated === true) !== record.deactivated) {
      return refuse("the record and resolution report different deactivation states");
    }
    // Do not let the signed document alone decide which assertion keys it speaks with.
    const documentVerdict = await verifyDidDocument(rawDoc, { now, trustedKeyArchive: { [input.did]: c1.key_archive } });
    checkpoint();
    if (!documentVerdict.valid) return refuse(`the subject's DID document did not verify: ${documentVerdict.errors.join("; ")}`);
    const doc = rawDoc as unknown as DidDocument;
    if (doc.seshat?.home_registry !== input.registry) return refuse("the signed DID document does not name the reached home");
    if (doc.seshat.deactivated === true && !record.deactivated) return refuse("the signed document reports deactivation but the record does not");
    if (doc.seshat.passport_hash !== undefined && doc.seshat.passport_hash !== record.passport_hash) {
      return refuse("the signed DID document names a different passport hash");
    }
    if (!isHash(record.did_document_hash) || record.did_document_hash !== didDocumentHash(rawDoc)) {
      return refuse("the signed document hash does not match the record's document hash");
    }
    const proofId = doc.proof.verificationMethod;
    const proofKey = findKey(c1, parseKeyId(proofId).fragment, { at: now });
    const docKey = doc.verificationMethod.find((key) => key.id === proofId);
    if (proofKey?.role !== "assertion" || proofKey.public_key_multibase !== docKey?.publicKeyMultibase) {
      return refuse("the DID document's signing key does not match the C1 assertion key archive");
    }

    checkpoint();
    const failure = await checkPublishedRegistrationPossession({
      possession: record.possession, card: c1, registeredAt,
      expected: {
        did: input.did, home_registry: input.registry, passport_hash: record.passport_hash,
        credentials_hash: record.credentials_hash, did_document_hash: record.did_document_hash,
        kind: record.kind, issuer_role: record.issuer_role,
      },
    });
    checkpoint();
    if (failure !== null) return refuse(failure);
    return { verified: true, status, errors: [] };
  } catch (error) {
    if (error instanceof DiscoveryDeadlineExceeded) throw error;
    return refuse("the registry's claim contained an unreadable member");
  }
}

const VIEW_HEADERS = ["x-registry-epoch", "x-registry-revision", "x-log-tree-size", "x-log-root", "x-checkpoint-iat"] as const;

/**
 * Compare the labels from readiness and every exact-DID response admitted into one view.
 * Even a 404 needs this check: an empty or unready replica cannot establish absence.
 */
export function discoveryViewProblem(input: {
  registry: string;
  readinessStatus: number;
  readiness: unknown;
  readinessHeaders: IncomingHttpHeaders;
  reads: IncomingHttpHeaders[];
}): string | null {
  const ready = object(input.readiness);
  if (input.readinessStatus !== 200 || ready?.ready !== true || ready.registry_did !== input.registry) {
    return "the reached registry did not report itself ready";
  }
  const views = [input.readinessHeaders, ...input.reads];
  const anyLabel = views.some((view) => VIEW_HEADERS.some((name) => view[name] !== undefined));
  if (ready.replica_of === undefined && !anyLabel) return null;
  const serving = object(ready.serving);
  if (typeof ready.replica_of !== "string" || ready.replica_of === "" || serving === null) {
    return "the replica did not name a ready checkpoint view";
  }
  const { epoch, revision, tree_size: size, root } = serving;
  const iat = input.readinessHeaders["x-checkpoint-iat"];
  const nonnegativeInteger = (value: unknown) => typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
  if (!nonnegativeInteger(epoch) || !nonnegativeInteger(revision) || !nonnegativeInteger(size) || !isHash(root) ||
      typeof iat !== "string" || !/^(0|[1-9][0-9]*)$/.test(iat) || !Number.isSafeInteger(Number(iat))) {
    return "the replica's ready checkpoint labels are unreadable";
  }
  const labels = [String(epoch), String(revision), String(size), root, iat];
  if (views.some((view) => VIEW_HEADERS.some((name, index) => view[name] !== labels[index]))) {
    return "the replica responses do not share the same ready checkpoint view";
  }
  return null;
}
