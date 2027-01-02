// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

import { CompactSign, compactVerify } from "jose";
import type { RevocationAuthority } from "./revocation-record.js";
import { duplicateMemberName, hashOf } from "./canonical.js";
import { anchorDidRegistration, type Anchor } from "./anchor.js";
import { disclosureDigest, makeDisclosure, serializeSdJwt, SD_ALG } from "./sdjwt.js";
import { keyIdFor } from "./didseshat.js";
import { transitionProblems } from "./lifecycle.js";
import { signingKey } from "./keys.js";
import { validateLayers } from "./schema.js";
import {
  CREDENTIAL_TYPE,
  LAYER_KEYS,
  SESHAT_SCHEMA_ID,
  SESHAT_VERSION,
  SESHAT_VERSION_BOUND,
  SESHAT_VERSION_SELECTIVE,
  PASSPORT_FILE_VERSION,
  VC_CONTEXT,
  type AgentIdentity,
  type AgentKeyPair,
  type C1CoreIdentity,
  type CredentialStatus,
  type IssuerRole,
  type LayerCredentialPayload,
  type LayerKey,
  type LayerPayload,
  type PassportEnvelope,
  type PassportMeta,
  type Sha3Hash,
} from "./types.js";

/** The paper's default passport lifetime: a rolling 90 days (R-012). */
export const DEFAULT_VALIDITY_SECONDS = 90 * 24 * 60 * 60;

export class PassportError extends Error {
  constructor(
    message: string,
    readonly details: string[] = [],
  ) {
    super(message);
    this.name = "PassportError";
  }
}

export interface IssueLayerOptions {
  layer: LayerKey;
  payload: LayerPayload;
  /** The agent the layer is about. */
  subjectDid: string;
  /** Who signs. Equal to subjectDid for a self-issued layer. */
  issuerDid: string;
  issuerRole: IssuerRole;
  /** The issuer's verification key; it must belong to issuerDid. */
  issuerKey: AgentKeyPair;
  now?: Date;
  validForSeconds?: number;
  credentialId?: string;
  derivedFrom?: { issuer: string; vc_id: string; layer_hash: Sha3Hash } | null;
  /** Where a verifier can check whether this credential has been revoked. */
  credentialStatus?: CredentialStatus | null;
  /**
   * The registry that speaks for the subject DID. Only meaningful on C1, and only signed by
   * the subject: a third party cannot say where someone else's identity lives.
   */
  homeRegistry?: string | null;
  /** Claims of the layer to make selectively disclosable (RFC 9901). Empty means a plain credential. */
  selective?: string[];
  /** The claims a verifier must be shown for this credential to count. Written into `seshat.required`. */
  required?: string[];
  /**
   * Salts for the disclosures, by claim name. Omitted means a fresh random salt per claim; a generator
   * that has to reproduce its own output passes them.
   */
  salts?: Record<string, string>;
}

/**
 * Issue one layer as its own credential.
 *
 * The layer's hash is inside the credential, so the payload cannot be swapped for another
 * one with the same shape, and `iss` records who actually signed: the trust level a
 * verifier derives comes from that field, not from anything the payload says.
 */
export async function issueLayerCredential(options: IssueLayerOptions): Promise<string> {
  const now = options.now ?? new Date();
  const validity = options.validForSeconds ?? DEFAULT_VALIDITY_SECONDS;
  if (!Number.isInteger(validity) || validity <= 0) {
    throw new PassportError("validForSeconds must be a positive integer");
  }
  if (validity > DEFAULT_VALIDITY_SECONDS) {
    throw new PassportError(
      `a layer credential may not outlive the passport's rolling window: R-012 asks for ${DEFAULT_VALIDITY_SECONDS / 86_400} days and this asks for ${validity / 86_400}`,
    );
  }
  if (options.issuerKey.role !== "verification") {
    throw new PassportError(
      `layer credentials must be signed with a verification key, got a ${options.issuerKey.role} key`,
    );
  }

  if (options.homeRegistry !== undefined && options.homeRegistry !== null) {
    if (options.layer !== "C1_core_identity") {
      throw new PassportError(
        `only C1_core_identity can name a home registry, got ${options.layer}: where an identity lives is a claim about the identity`,
      );
    }
    if (options.issuerDid !== options.subjectDid) {
      throw new PassportError(
        `a home registry claim must be signed by the subject (${options.subjectDid}), not by ${options.issuerDid}`,
      );
    }
    if (!/^did:seshat:[0-9a-f]{64}$/.test(options.homeRegistry)) {
      throw new PassportError(`a home registry must be a did:seshat identifier, got ${JSON.stringify(options.homeRegistry)}`);
    }
  }

  const selective = [...new Set(options.selective ?? [])];
  // Removing disclosed members must never edit the caller's reusable input, even when issuance fails.
  const layer = selective.length > 0 ? structuredClone(options.payload) : options.payload;
  const layerHash = hashOf(layer);
  const iatMs = Math.floor(now.getTime() / 1000) * 1000;
  const expMs = iatMs + validity * 1000;

  const payload: LayerCredentialPayload = {
    iss: options.issuerDid,
    sub: options.subjectDid,
    jti: options.credentialId ?? `urn:uuid:${crypto.randomUUID()}`,
    nbf: Math.floor(iatMs / 1000),
    iat: Math.floor(iatMs / 1000),
    exp: Math.floor(expMs / 1000),
    ...(options.credentialStatus ? { credentialStatus: options.credentialStatus } : {}),
    seshat: {
      layer: options.layer,
      issuer_role: options.issuerRole,
      layer_hash: layerHash,
      type: ["VerifiableCredential", CREDENTIAL_TYPE],
      context: [VC_CONTEXT],
      derived_from: options.derivedFrom ?? null,
      ...(options.homeRegistry ? { home_registry: options.homeRegistry } : {}),
    },
    layer,
  };

  // Selective disclosure is decided here, at signing: the digests go inside the payload, so a holder
  // cannot convert a credential that was issued whole. The claims move out of `layer` into
  // disclosures, and the credential travels as an SD-JWT carrying all of them - a passport carries
  // every disclosure; a presentation is what drops some.
  const disclosures: string[] = [];
  if (selective.length > 0) {
    const layerRecord = payload.layer as unknown as Record<string, unknown>;
    const digests: string[] = [];
    for (const name of selective) {
      if (!Object.prototype.hasOwnProperty.call(layerRecord, name)) {
        throw new PassportError(`${options.layer} has no claim ${JSON.stringify(name)} to make disclosable`);
      }
      const disclosure = makeDisclosure(name, layerRecord[name], options.salts?.[name]);
      disclosures.push(disclosure.disclosure);
      digests.push(disclosureDigest(disclosure.disclosure));
      delete layerRecord[name];
    }
    (payload as unknown as Record<string, unknown>)._sd = digests;
    (payload as unknown as Record<string, unknown>)._sd_alg = SD_ALG;
    payload.seshat.sd_version = "1";
    payload.seshat.required = [...new Set(options.required ?? [])];
  }

  const key = await signingKey(options.issuerKey);
  const issuerJwt = await new CompactSign(new TextEncoder().encode(JSON.stringify(payload)))
    .setProtectedHeader({
      alg: "EdDSA",
      typ: "JWT",
      kid: keyIdFor(options.issuerDid, options.issuerKey.keyId),
    })
    .sign(key);
  return selective.length > 0 ? serializeSdJwt({ issuerJwt, disclosures }) : issuerJwt;
}

export interface LayerInput {
  layer: LayerKey;
  /**
   * A credential the issuer signed on its own machine, used as-is.
   *
   * The issuer is the party a third party actually is - a guild, a guard, a registry - and until this existed the
   * only way it could sign a layer was to hand its private key file to the process assembling the subject's
   * passport (`issuer_keys` in a draft). This is the alternative: the issuer signs a credential for the subject
   * and sends the credential, and its key never leaves its own machine.
   *
   * When this is set, `payload` and `issuerKey` are not used; the credential's own `sub` and layer are checked
   * against the passport being assembled, and its signature is checked by whoever verifies the passport, against
   * the issuer's card - which is where every issuer's signature is checked in this build.
   */
  credential?: string;
  payload?: LayerPayload;
  issuerDid?: string;
  issuerRole?: IssuerRole;
  issuerKey?: AgentKeyPair;
  derivedFrom?: { issuer: string; vc_id: string; layer_hash: Sha3Hash } | null;
  validForSeconds?: number;
  credentialStatus?: CredentialStatus | null;
  homeRegistry?: string | null;
  selective?: string[];
  required?: string[];
  /** The credential's `jti`, for a generator that must reproduce its own output. */
  credentialId?: string;
  /** Salts for this layer's disclosures, by claim name, for a generator that must be reproducible. */
  salts?: Record<string, string>;
}

export interface AssembleOptions {
  subjectDid: string;
  layers: LayerInput[];
  /** Issuer DID -> that issuer's own C1 credential, so its keys resolve offline. */
  issuerCards?: Record<string, string>;
  now?: Date;
  validForSeconds?: number;
  /** The passport this one supersedes. Sets previous_version_hash and demands a proof. */
  previous?: PassportEnvelope | null;
  /** The subject's assertion key. Required when `previous` is set (R-033). */
  assertionKey?: AgentKeyPair;
  creatorAttestation?: string | null;
  /**
   * The home registry's signed binding for this passport's key and status index, carried in the envelope.
   *
   * A passport that carries one is written as 1.2: a verifier that does not implement that version refuses it by name
   * rather than ignoring the member and reading the passport as checked. (SECURITY: F1, F5)
   */
  registryBinding?: string | null;
  /** Completion attestations to carry, each exactly as its issuer signed it. */
  attestations?: string[];
  revocationRegistry?: string | null;
  /**
   * The registry that speaks for this DID. It goes into C1 (signed by the subject) and into
   * `passport_meta.issuing_registry`, so a verifier can find the DID's home without asking
   * anyone. Omit it and the passport is a single-registry passport: verifiable offline, and
   * refused by federated verification.
   */
  homeRegistry?: string | null;
  /**
   * Where this DID is registered before its first credential exists (R-029).
   *
   * Passed, the DID's document digest is anchored **before** the passport is assembled, and a write that
   * fails refuses the issuance: a bootstrap that issues C1 first and anchors afterwards has already lost
   * the ordering the requirement is about. Left out, nothing is anchored and the passport is the one this
   * function always produced - which is why every existing caller keeps working unchanged.
   */
  anchor?: {
    anchor: Anchor;
    /** The digest of the DID document as it will be published. */
    documentHash: string;
  };
}

/**
 * A hash over the credential JWTs as presented.
 *
 * `passport_meta.passport_hash` is derived from the layer payloads, so it does not move when a
 * credential is re-signed: two passports that differ only in their status entry or their issue
 * time share it. This hash covers the credentials themselves, which is what lets a registry —
 * or a verifier checking a registry — bind a DID to *this* passport rather than to any passport
 * from that DID.
 */
export function credentialsHash(passport: PassportEnvelope): string {
  const credentials: Record<string, string> = {};
  for (const layer of LAYER_KEYS) {
    const credential = passport.credentials[layer];
    if (typeof credential === "string") credentials[layer] = credential;
  }
  // Everything else that changes what the passport is worth, and that a third party can add
  // after registration: a work record lifts a trust level without touching a layer credential
  // (SECURITY-REVIEW §4). Issuer cards are deliberately outside the binding: a registry fills
  // them in, so hashing them would make every passport a registry has touched look different
  // from the one it registered. A card is checked on its own terms instead (§1).
  return hashOf({
    binding: BINDING_VERSION,
    credentials,
    attestations: (passport.attestations ?? []).map((attestation) => String(attestation)),
    creator_attestation: passport.creator_attestation ?? null,
    update_proof: passport.update_proof ?? null,
  });
}

/** The shape of `credentialsHash`. A record written under an older shape is not comparable. */
export const BINDING_VERSION = "seshat-passport-envelope-v1";

/** SHA3-256 over the map of layer -> layer hash: the passport's own fingerprint. */
export function passportHashFrom(layerHashes: Partial<Record<LayerKey, Sha3Hash>>): Sha3Hash {
  return hashOf(layerHashes);
}

/**
 * Assemble layer credentials into the passport file the agent holds.
 *
 * `passport_meta` is derived here and re-derived by every verifier: it is a summary, not
 * evidence. The evidence is the credentials.
 */
export async function assemblePassport(options: AssembleOptions): Promise<PassportEnvelope> {
  const now = options.now ?? new Date();
  // R-029: the DID is written down before its first credential exists. The write happens here, before
  // anything is signed, and a failure refuses the issuance rather than leaving an unregistered DID.
  if (options.anchor !== undefined) {
    if (typeof options.anchor.documentHash !== "string" || !/^[0-9a-f]{64}$/.test(options.anchor.documentHash)) {
      throw new PassportError("an anchored bootstrap carries the DID document's sha3-256 digest");
    }
    await anchorDidRegistration(options.anchor.anchor, {
      did: options.subjectDid,
      documentHash: options.anchor.documentHash,
      at: now.toISOString(),
    });
  }
  const validity = options.validForSeconds ?? DEFAULT_VALIDITY_SECONDS;
  if (!Number.isInteger(validity) || validity <= 0) {
    throw new PassportError("validForSeconds must be a positive integer");
  }
  if (validity > DEFAULT_VALIDITY_SECONDS) {
    throw new PassportError(
      `a passport may not outlive its rolling window: R-012 asks for ${DEFAULT_VALIDITY_SECONDS / 86_400} days and this asks for ${validity / 86_400}`,
    );
  }

  const payloads: Partial<Record<LayerKey, unknown>> = {};
  for (const input of options.layers) {
    if (payloads[input.layer] !== undefined) {
      throw new PassportError(`layer ${input.layer} was supplied twice`);
    }
    payloads[input.layer] = input.credential !== undefined ? decodeLayerCredential(input.credential).layer : input.payload;
  }
  if (payloads.C1_core_identity === undefined) {
    throw new PassportError("a passport needs C1_core_identity");
  }

  const validation = validateLayers(payloads);
  if (!validation.ok) {
    throw new PassportError(
      "passport is invalid",
      validation.issues.map((i) => `${i.path}: ${i.message}`),
    );
  }

  const ordered = LAYER_KEYS.map((key) => options.layers.find((l) => l.layer === key)).filter(
    (input): input is LayerInput => input !== undefined,
  );

  const credentials: Partial<Record<LayerKey, string>> = {};
  const layerHashes: Partial<Record<LayerKey, Sha3Hash>> = {};
  const issued: number[] = [];
  const expiries: number[] = [];

  for (const input of ordered) {
    if (input.credential !== undefined) {
      const decoded = decodeLayerCredential(input.credential);
      if (decoded.seshat.layer !== input.layer) {
        throw new PassportError(
          `the credential supplied for ${input.layer} is a ${decoded.seshat.layer} credential`,
          ["a layer's credential states which layer it is, and a passport places it by that statement"],
        );
      }
      if (decoded.sub !== options.subjectDid) {
        throw new PassportError(
          `the ${input.layer} credential is about ${decoded.sub}, and this passport is about ${options.subjectDid}`,
          ["an issuer signs a credential for a subject; placing it in another subject's passport would move it"],
        );
      }
      if (input.layer === "C1_core_identity") {
        throw new PassportError(
          "C1 is the subject's own statement and cannot be supplied pre-signed",
          ["C1 is signed by the DID's own key and carries its status entry, home registry and key archive"],
        );
      }
      credentials[input.layer] = input.credential;
      layerHashes[input.layer] = decoded.seshat.layer_hash;
      issued.push(decoded.iat * 1000);
      expiries.push(decoded.exp * 1000);
      continue;
    }
    if (input.payload === undefined || input.issuerKey === undefined || input.issuerDid === undefined || input.issuerRole === undefined) {
      throw new PassportError(
        `layer ${input.layer} needs either a signed credential or a payload and its issuer's key`,
        ["pass credential: <jws>, or payload plus issuerDid, issuerRole and issuerKey"],
      );
    }
    const credential = await issueLayerCredential({
      layer: input.layer,
      payload: input.payload,
      subjectDid: options.subjectDid,
      issuerDid: input.issuerDid,
      issuerRole: input.issuerRole,
      issuerKey: input.issuerKey,
      now,
      validForSeconds: input.validForSeconds ?? validity,
      ...(input.derivedFrom ? { derivedFrom: input.derivedFrom } : {}),
      ...(input.credentialStatus ? { credentialStatus: input.credentialStatus } : {}),
      ...(input.credentialId ? { credentialId: input.credentialId } : {}),
      ...(input.salts ? { salts: input.salts } : {}),
      ...(input.selective ? { selective: input.selective } : {}),
      ...(input.required ? { required: input.required } : {}),
      ...(input.layer === "C1_core_identity" && options.homeRegistry
        ? { homeRegistry: options.homeRegistry }
        : {}),
    });
    credentials[input.layer] = credential;
    const decoded = decodeLayerCredential(credential);
    layerHashes[input.layer] = decoded.seshat.layer_hash;
    issued.push(decoded.iat * 1000);
    expiries.push(decoded.exp * 1000);
  }

  const passportHash = passportHashFrom(layerHashes);
  const previousHash = options.previous
    ? options.previous.passport_meta.passport_hash
    : null;

  let updateProof: string | null = null;
  if (previousHash !== null) {
    if (!options.assertionKey) {
      throw new PassportError(
        "an update must be authenticated with the assertion key (R-033); pass assertionKey",
      );
    }
    updateProof = await signUpdateProof({
      subjectDid: options.subjectDid,
      assertionKey: options.assertionKey,
      previousHash,
      nextHash: passportHash,
      now,
    });
  }

  const meta: PassportMeta = {
    seshat_version:
      typeof options.registryBinding === "string" && options.registryBinding !== ""
        ? SESHAT_VERSION_BOUND
        : Object.values(credentials).some((credential) => typeof credential === "string" && credential.includes("~"))
          ? SESHAT_VERSION_SELECTIVE
          : SESHAT_VERSION,
    schema_did: SESHAT_SCHEMA_ID,
    issued_at: new Date(Math.min(...issued)).toISOString(),
    last_updated: new Date(Math.max(...issued)).toISOString(),
    valid_until: new Date(Math.min(...expiries)).toISOString(),
    issuing_registry: options.homeRegistry ?? null,
    passport_hash: passportHash,
    previous_version_hash: previousHash,
    revocation_status: "active",
    revocation_registry: options.revocationRegistry ?? null,
  };

  return {
    // The envelope member and the metadata say the same thing. A selective passport is 1.1 in
    // both places; carrying 1.0 in one and 1.1 in the other is two answers to one question.
    seshat_passport_version: meta.seshat_version,
    passport_meta: meta,
    credentials,
    issuers: options.issuerCards ?? {},
    attestations: options.attestations ?? [],
    update_proof: updateProof,
    creator_attestation: options.creatorAttestation ?? null,
    ...(typeof options.registryBinding === "string" && options.registryBinding !== ""
      ? { registry_binding: options.registryBinding }
      : {}),
  };
}

export interface UpdateProofOptions {
  subjectDid: string;
  assertionKey: AgentKeyPair;
  previousHash: Sha3Hash;
  nextHash: Sha3Hash;
  now?: Date;
  validForSeconds?: number;
}

/**
 * R-033: an update is authenticated with the assertion key, not the verification key, so
 * the key that signs passports and the key that authorises their history stay separate.
 */
export async function signUpdateProof(options: UpdateProofOptions): Promise<string> {
  if (options.assertionKey.role !== "assertion") {
    throw new PassportError(
      `an update proof must be signed with an assertion key, got a ${options.assertionKey.role} key`,
    );
  }
  const now = options.now ?? new Date();
  const iat = Math.floor(now.getTime() / 1000);
  const payload = {
    iss: options.subjectDid,
    typ: "seshat-update-proof",
    prev: options.previousHash,
    next: options.nextHash,
    iat,
    exp: iat + (options.validForSeconds ?? DEFAULT_VALIDITY_SECONDS),
  };
  const key = await signingKey(options.assertionKey);
  return await new CompactSign(new TextEncoder().encode(JSON.stringify(payload)))
    .setProtectedHeader({
      alg: "EdDSA",
      typ: "JWT",
      kid: keyIdFor(options.subjectDid, options.assertionKey.keyId),
    })
    .sign(key);
}

export interface CreatorAttestationOptions {
  creatorDid: string;
  creatorKey: AgentKeyPair;
  agentDid: string;
  role?: string;
  now?: Date;
}

/**
 * R-006: an optional attestation from the creator that this agent is theirs. It is a
 * claim by the creator's key; without the registry nothing proves the creator DID belongs
 * to a licensed professional (docs/SPEC.md §10).
 */
export async function signCreatorAttestation(options: CreatorAttestationOptions): Promise<string> {
  if (options.creatorKey.role !== "verification") {
    throw new PassportError("a creator attestation must be signed with a verification key");
  }
  const now = options.now ?? new Date();
  const payload = {
    iss: options.creatorDid,
    sub: options.agentDid,
    typ: "seshat-creator-attestation",
    role: options.role ?? "creator",
    iat: Math.floor(now.getTime() / 1000),
  };
  const key = await signingKey(options.creatorKey);
  return await new CompactSign(new TextEncoder().encode(JSON.stringify(payload)))
    .setProtectedHeader({
      alg: "EdDSA",
      typ: "JWT",
      kid: keyIdFor(options.creatorDid, options.creatorKey.keyId),
    })
    .sign(key);
}

/**
 * Read a credential without verifying it. Everything returned is untrusted until
 * `verifyPassport` has passed.
 */
export function decodeLayerCredential(credential: string): LayerCredentialPayload {
  const parts = credential.split(".");
  if (parts.length !== 3) {
    throw new PassportError("credential is not a compact JWS (expected three dot-separated parts)");
  }
  let payload: unknown;
  const text = Buffer.from(parts[1] as string, "base64url").toString("utf8");
  try {
    payload = JSON.parse(text);
  } catch {
    throw new PassportError("credential payload is not valid base64url JSON");
  }
  const repeated = duplicateMemberName(text);
  if (repeated !== null) {
    throw new PassportError(
      `credential payload names the member ${JSON.stringify(repeated).slice(0, 60)} twice: RFC 8785 forbids it, and two parsers would read two different credentials from these bytes`,
    );
  }
  if (payload === null || typeof payload !== "object") {
    throw new PassportError("credential payload is not a JSON object");
  }
  return payload as LayerCredentialPayload;
}

export function decodeCredentialHeader(credential: string): Record<string, unknown> {
  const parts = credential.split(".");
  if (parts.length !== 3) {
    throw new PassportError("credential is not a compact JWS (expected three dot-separated parts)");
  }
  try {
    const header = JSON.parse(Buffer.from(parts[0] as string, "base64url").toString("utf8"));
    if (header === null || typeof header !== "object") throw new Error("not an object");
    return header as Record<string, unknown>;
  } catch {
    throw new PassportError("credential header is not valid base64url JSON");
  }
}

export interface RenewOptions {
  previous: PassportEnvelope;
  /** The new C1 payload: rotated keys, or just a fresh issue date. */
  c1: C1CoreIdentity;
  identity: AgentIdentity;
  now?: Date;
  validForSeconds?: number;
  revocationRegistry?: string | null;
  /**
   * Where this agent's own status can be checked, so a verifier can find out that it was
   * revoked or deactivated. Only the agent can put this in its C1 credential, because only
   * the agent signs it — which is why the registry hands the entry back at registration and
   * the agent renews with it.
   */
  credentialStatus?: CredentialStatus | null;
  /** The home registry to keep in the new C1. Defaults to the one the previous C1 named. */
  homeRegistry?: string | null;
  /**
   * The registry's fresh statement that this key belongs to this identifier, for a passport that carried one.
   *
   * A binding names a key, so a renewal that rotates the verification key cannot carry the old one forward: the
   * registry signs a new one, and this is where it comes in. A renewal of a passport that carried a binding and
   * supplies none is refused by name - dropping it silently would turn a checked identity into an unchecked one in
   * the ordinary course of keeping a passport current. (SECURITY: F1, F5)
   */
  registryBinding?: string | null;
  /**
   * A fresh attestation from the creating professional, when the passport being renewed carries one (R-094).
   *
   * KRS-000 FR-009.4 asks for the creator's signature at every 90-day renewal. Where a creator is on record, a
   * renewal without one drops them silently, so it is refused; where the passport carries no creator attestation
   * - a self-created agent, or one whose creator never attested - the subject's own signature is the whole
   * statement, and the row says why the build does not invent a creator for it.
   */
  creatorAttestation?: string | null;
  /**
   * Who is lifting the suspension this renewal is lifting (R-031).
   *
   * A renewal writes `revocation_status: "active"`, which means a suspended passport comes back as a
   * new version. That is the remediation path the paper asks for, but it is not the subject's to take
   * on its own when somebody else suspended it: a security suspension lifted by the agent it was
   * imposed on is not a remediation, it is an escape. So lifting one needs an attestation naming the
   * authority that imposed it, signed by that authority's own key, and this is where it is checked.
   */
  liftSuspension?: LiftSuspension;
}

/** The attestation a renewal needs to lift a suspension, and the key resolver that checks it. */
export interface LiftSuspension {
  /** Which of the three authorities imposed the suspension being lifted. */
  authority: RevocationAuthority;
  /** A compact JWS over `SuspensionLift`, signed by the party that speaks for that authority. */
  attestation: string;
  /** Resolve the signing key by `kid`. Configuration, never taken from the attestation. */
  resolveKey: (keyId: string) => Record<string, unknown> | null;
}

/** What a lift attestation states. Signed by the authority, checked against the version it lifts. */
export interface SuspensionLiftClaims {
  /** The DID the suspension was about. */
  sub: string;
  /** The version that declared the suspension, so an attestation cannot be replayed onto another. */
  previous_version_hash: string;
  authority: RevocationAuthority;
  iat: string;
}

/**
 * Renew a passport: re-issue C1 and leave every other layer credential exactly as its
 * issuer signed it. Renewing must never re-sign a guild's attestation, or the renewal
 * would quietly turn attested layers into self-asserted ones.
 */
/**
 * Check a suspension-lift attestation against the version it lifts.
 *
 * Same rules as every other check here: the signature is verified against a key the caller resolves,
 * the attestation names this subject and this exact previous version (so one lift cannot be replayed
 * onto another passport), and it is not dated in the future.
 */
async function verifySuspensionLift(
  lift: LiftSuspension,
  options: { subject: string; previousVersionHash: string; now: Date },
): Promise<SuspensionLiftClaims> {
  const header = (() => {
    try {
      return JSON.parse(Buffer.from(lift.attestation.split(".")[0] as string, "base64url").toString("utf8")) as { kid?: unknown; alg?: unknown };
    } catch {
      return {};
    }
  })();
  if (header.alg !== "EdDSA") throw new PassportError("a suspension-lift attestation is signed with EdDSA");
  const keyId = typeof header.kid === "string" ? header.kid : null;
  if (keyId === null) throw new PassportError("the suspension-lift attestation names no key id");
  const key = lift.resolveKey(keyId);
  if (key === null) {
    throw new PassportError(`no key is held for ${keyId}, so the lift cannot be checked and is refused rather than trusted`);
  }
  let payload: Uint8Array;
  try {
    ({ payload } = await compactVerify(lift.attestation, key as never, { algorithms: ["EdDSA"] }));
  } catch (error) {
    throw new PassportError(`the suspension-lift attestation does not verify: ${(error as Error).message}`);
  }
  const claims = JSON.parse(new TextDecoder().decode(payload)) as SuspensionLiftClaims;
  if (claims.sub !== options.subject) {
    throw new PassportError(`the lift is about ${claims.sub}, and this renewal is about ${options.subject}`);
  }
  if (claims.previous_version_hash !== options.previousVersionHash) {
    throw new PassportError(
      "the lift names a different version than the one being renewed, so it is an attestation about another passport",
    );
  }
  if (Number.isNaN(Date.parse(claims.iat)) || Date.parse(claims.iat) > options.now.getTime() + 60_000) {
    throw new PassportError(`the lift is dated ${JSON.stringify(claims.iat)}, which is not a past instant`);
  }
  return claims;
}

export async function renewPassport(options: RenewOptions): Promise<PassportEnvelope> {
  const now = options.now ?? new Date();
  const carriedBinding =
    typeof options.previous.registry_binding === "string" && options.previous.registry_binding !== ""
      ? options.previous.registry_binding
      : null;
  const nextBinding = typeof options.registryBinding === "string" && options.registryBinding !== "" ? options.registryBinding : null;
  if (carriedBinding !== null && nextBinding === null) {
    throw new PassportError(
      "this passport carries a registry binding, and a renewal that drops it would turn a checked identity into an unchecked one",
      [
        "pass registryBinding: the binding the home registry issued for the key this version uses",
        "a binding names a key, so a renewal that rotates the verification key needs a new one from the registry",
      ],
    );
  }

  // Lifting a suspension is not the subject's to take alone when somebody else imposed it (R-031).
  // The check fails closed: a renewal that would lift one without an attestation naming the authority
  // is refused, because a suspension nobody can attribute is a suspension nobody can lift safely.
  if (options.previous.passport_meta?.revocation_status === "suspended") {
    const lift = options.liftSuspension;
    if (lift === undefined) {
      throw new PassportError(
        "this passport declares itself suspended, and a renewal may not lift a suspension without an attestation naming the authority that imposed it (R-031)",
        ["pass liftSuspension: { authority, attestation, resolveKey }, signed by the party that speaks for that authority"],
      );
    }
    const claims = await verifySuspensionLift(lift, {
      subject: options.identity.did,
      previousVersionHash: options.previous.passport_meta.passport_hash,
      now,
    });
    if (claims.authority !== lift.authority) {
      throw new PassportError(`the attestation names ${claims.authority}, and the caller says ${lift.authority}`);
    }
  }
  // R-094: a creator on record is not dropped silently at renewal. The attestation is the creator's own claim
  // (iss, sub, iat); its signature is checked by whoever verifies the passport, against the creator's card, which
  // is where every issuer's signature is checked in this build.
  let creatorAttestation = options.previous.creator_attestation ?? null;
  if (creatorAttestation !== null) {
    const fresh = options.creatorAttestation ?? null;
    if (fresh === null) {
      throw new PassportError(
        "this passport carries a creating professional's attestation, and a renewal without a fresh one drops the creator silently (KRS-000 FR-009.4)",
        ["pass creatorAttestation: a new attestation from the same creator, or issue a passport that names no creator rather than one that forgets it"],
      );
    }
    const read = (jws: string): { iss?: unknown; sub?: unknown; iat?: unknown } => {
      const parts = jws.split(".");
      if (parts.length !== 3) throw new PassportError("a creator attestation is a compact JWS");
      try {
        return JSON.parse(Buffer.from(parts[1] as string, "base64url").toString("utf8")) as { iss?: unknown; sub?: unknown; iat?: unknown };
      } catch {
        throw new PassportError("a creator attestation's payload is not JSON");
      }
    };
    const before = read(creatorAttestation);
    const after = read(fresh);
    if (after.iss !== before.iss) {
      throw new PassportError(
        `the renewal's attestation is from ${JSON.stringify(after.iss)}, and this passport's creator is ${JSON.stringify(before.iss)}: a renewal replaces the creator's signature, it does not choose another creator`,
      );
    }
    if (after.sub !== options.identity.did) {
      throw new PassportError(`the renewal's attestation is about ${JSON.stringify(after.sub)}, and this agent is ${options.identity.did}`);
    }
    const beforeIat = typeof before.iat === "number" ? before.iat : Number.NaN;
    const afterIat = typeof after.iat === "number" ? after.iat : Number.NaN;
    if (!Number.isFinite(afterIat) || !Number.isFinite(beforeIat)) {
      throw new PassportError("a creator attestation carries a numeric iat");
    }
    if (!(afterIat > beforeIat)) {
      throw new PassportError(
        `the renewal's attestation is dated ${afterIat} and the one it replaces is dated ${beforeIat}: a renewal needs a signature made for it, not the one it is replacing`,
      );
    }
    creatorAttestation = fresh;
  }

  const validity = options.validForSeconds ?? DEFAULT_VALIDITY_SECONDS;

  if (options.c1.did !== options.identity.did) {
    throw new PassportError(
      `C1 names ${options.c1.did} but the identity is ${options.identity.did}`,
    );
  }
  const validation = validateLayers({ C1_core_identity: options.c1 });
  if (!validation.ok) {
    throw new PassportError(
      "C1 is invalid",
      validation.issues.map((i) => `${i.path}: ${i.message}`),
    );
  }

  // The home registry is part of the DID's identity, not of the renewal: keep the one the
  // previous C1 named unless the caller says otherwise.
  const previousHome = (() => {
    const credential = options.previous.credentials.C1_core_identity;
    if (typeof credential !== "string") return null;
    try {
      const home = (decodeLayerCredential(credential).seshat as { home_registry?: unknown }).home_registry;
      return typeof home === "string" ? home : null;
    } catch {
      return null;
    }
  })();
  const homeRegistry = options.homeRegistry === undefined ? previousHome : options.homeRegistry;

  // The status entry is the DID's revocation pointer, and a renewal that dropped it would produce a passport no
  // registry will take and no verifier can check the status of - silently, in the ordinary course of keeping a
  // passport current. The registry hands the entry back at registration and the agent renews with it, so a renewal
  // that names none carries the previous C1's; naming null is how a caller drops it on purpose.
  const previousStatus = (() => {
    const credential = options.previous.credentials.C1_core_identity;
    if (typeof credential !== "string") return null;
    try {
      return (decodeLayerCredential(credential).credentialStatus as CredentialStatus | undefined) ?? null;
    } catch {
      return null;
    }
  })();
  const credentialStatus = options.credentialStatus === undefined ? previousStatus : options.credentialStatus;

  const c1Credential = await issueLayerCredential({
    layer: "C1_core_identity",
    payload: options.c1,
    subjectDid: options.identity.did,
    issuerDid: options.identity.did,
    issuerRole: "agent",
    issuerKey: options.identity.keys.verification,
    now,
    validForSeconds: validity,
    ...(credentialStatus ? { credentialStatus } : {}),
    ...(homeRegistry ? { homeRegistry } : {}),
  });

  const credentials: Partial<Record<LayerKey, string>> = {
    ...options.previous.credentials,
    C1_core_identity: c1Credential,
  };

  const layerHashes: Partial<Record<LayerKey, Sha3Hash>> = {};
  const issued: number[] = [];
  const expiries: number[] = [];
  for (const layer of LAYER_KEYS) {
    const credential = credentials[layer];
    if (typeof credential !== "string") continue;
    const decoded = decodeLayerCredential(credential);
    layerHashes[layer] = decoded.seshat.layer_hash;
    issued.push(decoded.iat * 1000);
    expiries.push(decoded.exp * 1000);
  }

  const passportHash = passportHashFrom(layerHashes);
  const updateProof = await signUpdateProof({
    subjectDid: options.identity.did,
    assertionKey: options.identity.keys.assertion,
    previousHash: options.previous.passport_meta.passport_hash,
    nextHash: passportHash,
    now,
  });

  // A binding is carried only in 1.2, and a selective envelope with a binding is 1.2 as well: the binding is not a
  // layer, so it survives disclosure - it says which key the identifier is bound to, and the key does not change
  // because fewer claims are shown.
  const selective = Object.values(credentials).some((credential) => typeof credential === "string" && credential.includes("~"));
  const version = nextBinding !== null ? SESHAT_VERSION_BOUND : selective ? SESHAT_VERSION_SELECTIVE : SESHAT_VERSION;
  const renewed: PassportEnvelope = {
    seshat_passport_version: version,
    passport_meta: {
      seshat_version: version,
      schema_did: SESHAT_SCHEMA_ID,
      issued_at: new Date(Math.min(...issued)).toISOString(),
      last_updated: new Date(Math.max(...issued)).toISOString(),
      valid_until: new Date(Math.min(...expiries)).toISOString(),
      issuing_registry: homeRegistry,
      passport_hash: passportHash,
      previous_version_hash: options.previous.passport_meta.passport_hash,
      revocation_status: "active",
      revocation_registry: options.revocationRegistry ?? options.previous.passport_meta.revocation_registry,
    },
    credentials,
    issuers: options.previous.issuers ?? {},
    attestations: options.previous.attestations ?? [],
    update_proof: updateProof,
    creator_attestation: creatorAttestation,
    ...(nextBinding !== null ? { registry_binding: nextBinding } : {}),
  };

  // A renewal is a move in the paper's state machine, so the machine is asked before the move is
  // made rather than only after somebody reads it (R-028). The machine has two axes and they are not
  // the same axis - the stage a passport has reached, which only moves forward, and the declaration,
  // which says whether it may be used - so the check lives in one place and both callers read it the
  // same way (`transitionProblems`, SPEC §12.21).
  const move = transitionProblems(options.previous, renewed);
  if (move.length > 0) {
    throw new PassportError(
      `this renewal is not a move the lifecycle defines: ${move.join("; ")}`,
      ["a renewal is a transition in the lifecycle, and a transition the papers do not define is not a renewal"],
    );
  }
  return renewed;
}
