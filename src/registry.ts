// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The Seshat registry (Seshat v0.4, Phase 5).
 *
 * A small HTTP service that does four things, all of them things the previous phases said
 * were missing:
 *
 *   1. agents and issuers register, publishing a passport and a signed DID document;
 *   2. the registry serves those documents at `/did/seshat/<id>`, which is the HTTPS
 *      resolution profile from docs/DID-METHOD-SESHAT.md §5.2;
 *   3. it publishes one status list, so revocation has a canonical home;
 *   4. it verifies a passport online, filling in issuer cards the presenter did not ship and
 *      checking its own records.
 *
 * What it is not: an authority. It records what people told it and checks that each claim is
 * signed. A DID registered here is a DID that exists and has keys; it is not a DID whose
 * owner has been vetted. Registration is open by design, and the honest consequence is that
 * "registered" means "known to this registry", not "trustworthy".
 *
 * Storage is a JSON file, replaced atomically on every write. Phase 6 swaps it for a
 * database behind the same `RegistryStore` interface.
 */

import { createServer, type IncomingMessage, type Server as HttpServer, type ServerResponse } from "node:http";
import type { RevocationAuthority } from "./revocation-record.js";
import { issueSuspensionRegister } from "./suspension-register.js";
import { issueRegistryBinding } from "./registry-binding.js";
import {
  deviceNullifier,
  entropyCommitment,
  entropyNullifier,
  PUP_SALT_TAG,
  PUP_TREE_DEPTH,
  PupRegister,
  type AbsenceProof,
  type PupStatement,
} from "./pup.js";
import { sha3_256Hex } from "./canonical.js";
import { fieldOfBytes } from "./poseidon2.js";
import { deviceKeyHash, issueDeviceBinding, verifyDeviceBinding, type AuthenticatorCredential } from "./device-binding.js";
import {
  didHalves,
  pupPublicInputs,
  readPupProof,
  type PupProof,
  type PupProofStatement,
  type PupProofVerifier,
} from "./pup-proof.js";

import { checkMtpReport, transparencyObligation } from "./transparency.js";
import { recoveryUse, type RecoveryUse } from "./recovery.js";
import { issueRegistryAttestation } from "./registry-attestation.js";
import { authorizeRequest, consumePersistedNonce, REQUEST_MAX_AGE_SECONDS, reservationBindingC1, reservationCardLabelProblem, signRequest, signedRequestFrom, verifyRequestSignature } from "./registry-auth.js";
import { verifyHttpRequest, type HttpMessage } from "./http-signature.js";
import { createServer as createHttpsServer, type Server as HttpsServer } from "node:https";
import { createHash, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import * as net from "node:net";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { acquireRegistryServeLock, type RegistryServeLock, withRegistryDirectoryLock } from "./registry-lock.js";
import { createMessage, packAnoncrypt, packAuthcrypt, packPlaintext, packSignedAnoncrypt, unpack, validateMessage, DIDCOMM_AUTHCRYPT_ALG, DIDCOMM_SIGNED_TYPE, type DidcommMessage, type RecipientKey } from "./didcomm.js";
import { anchorCredential, latestSnapshot, snapshotRefusal, storedSnapshot, verifyStorableSnapshot, type StoredSnapshot, type VcAnchor } from "./l3.js";
export { readServeLock, REGISTRY_SERVE_LOCK, STALE_LOCK_MS, withRegistryDirectoryLock } from "./registry-lock.js";
import { join } from "node:path";
import {
  didDocumentFromC1,
  verifyDidDocument,
  type DidDocument,
} from "./didresolver.js";
import { hashOf } from "./canonical.js";
import type { ActionEntry } from "./action-log.js";
import type { BeliefBundle } from "./beliefs.js";
import type { SnapshotClaims } from "./oracle.js";
import type { NetworkParametersClaim } from "./porting.js";
import {
  admitMigration,
  FileMigrationLedger,
  readIntent,
  readReceipt,
  verifyExportCredential,
  verifyMigrationApproval,
  issueMigrationApproval,
  verifyMigrationIntent,
  witnessDidsOf,
  type MigrationIntentClaims,
  type Signer,
} from "./migration.js";
import { hasCredentialHeaders, httpRequest, isLoopbackAddress } from "./http.js";
import {
  auditPath,
  checkEquivocationEvidence,
  leafHash,
  merkleRoot,
  signTreeHead,
  EQUIVOCATION_PROOF_TYPE,
  type EquivocationProof,
  type LogEntry,
} from "./log.js";
import { credentialsHash, decodeLayerCredential, issueLayerCredential, PassportError } from "./issue.js";
import { compactVerify } from "jose";
import { isDidSeshat, parseKeyId, publicJwkFromMultibase, roleOfFragment } from "./didseshat.js";
import { findKey } from "./identity.js";
import { SAMPLE_SCRIBE, sampleC1 } from "./sample.js";
import {
  ChainStatusListFetcher,
  DEFAULT_STATUS_LIST_SIZE,
  HttpStatusListFetcher,
  issueStatusListCredential,
  statusEntry,
  type StatusListFetcher,
} from "./statuslist.js";
import {
  issueTrustListCredential,
  registryEndpoint,
  verifyFederatedPassport,
  type FederatedVerifyResult,
  type RegistryEndpoint,
} from "./federation.js";
import { generateAgentIdentity, identityFromFile, keyFileFromIdentity, type AgentKeyFile } from "./keys.js";
import {
  bumpReplicationRevision,
  compareCheckpoints,
  createRegistryCheckpoint,
  fetchCheckpoint,
  installCheckpoint,
  loadInstalledCheckpoint,
  ReplicaStore,
  verifyInstalledCheckpoint,
  verifyRegistryCheckpoint,
  type CheckpointSnapshot,
} from "./replication.js";
import { STRONG_LAYERS } from "./layers.js";
import { registryCoverage } from "./coverage.js";
import { validateEnvelopeShell } from "./schema.js";
import { issueIssuerVouch, levelOf, verifyIssuerVouch, vouchBook, type IssuerLevel } from "./vouch.js";
import { didDocumentHash, registrationPossession, verifyRegistrationPossession } from "./registration.js";
import { verifyPassport, type CheckResult, type VerifyResult } from "./verify.js";
import {
  type AgentIdentity,
  type C1CoreIdentity,
  type CredentialStatus,
  LAYER_KEYS,
  type IssuerRole,
  type LayerKey,
  type PassportEnvelope,
} from "./types.js";

/** Refuse a write whose authorisation was checked against a record that has since changed. */
export function assertExpectedPrevious(
  input: { did: string; expectedPrevious?: string | null },
  existing: { credentials_hash: string } | null,
): void {
  if (input.expectedPrevious === undefined) return;
  const current = existing?.credentials_hash ?? null;
  if (current !== input.expectedPrevious) {
    throw new RegistrationConflict(
      `${input.did} changed while this registration was being checked: it was authorised against a different record than the one now held, so it is refused. Retry against the current record`,
    );
  }
}

export class RegistrationConflict extends PassportError {}

export const REGISTRY_FILE = "registry.json";
export const REGISTRY_KEYS_FILE = "registry.keys.json";
export const REGISTRY_ADMIN_FILE = "admin.token";

export type RegistryKind = "agent" | "issuer";

export interface RegistryRecord {
  did: string;
  kind: RegistryKind;
  /** For issuers: the role the passport's layers claim for them. */
  issuer_role: IssuerRole | null;
  registered_at: string;
  passport_hash: string;
  /**
   * A hash over the credential JWTs as presented, which is what makes the registry verify
   * *this* passport rather than any passport from this DID. `passport_hash` is derived from
   * the layer payloads, so it does not change when a credential is re-signed; this does.
   */
  credentials_hash: string;
  /** The agent's own C1 credential, so a verifier can resolve its key without being shipped it. */
  c1_credential: string;
  /**
   * The proof of possession this registration was authorised by, kept so a verifier can ask who
   * authorised a record rather than taking the registry's word: a claim that a DID is registered
   * somewhere only counts as evidence about that DID when this proof verifies against a key the DID
   * holds (tenth pass, the equivocation veto). Null on records written before it was kept.
   */
  possession?: string | null;
  did_document: DidDocument;
  /** The bit this DID owns in the registry's status list. */
  status_list_index: number;
  /**
   * The registry that speaks for this DID. It is this one: registration refuses a passport
   * that names another registry as its home, which is what keeps one DID from having two
   * homes. Records written before federation are read as homed here.
   */
  home_registry: string;
  revoked: boolean;
  revoked_at: string | null;
  revoked_reason: string | null;
  /**
   * Which of the three authorities the papers name revoked it: the agent itself, a guard, or the
   * registry's governance (R-036). Null on a record revoked before this was recorded, and the reader
   * is told null means "not recorded" rather than "no authority".
   */
  revoked_authority: RevocationAuthority | null;
  /**
   * Deactivation is terminal and distinct from revocation: a revoked credential can be
   * reissued, a deactivated DID is out of circulation for good. It is enforced in three
   * places — this record, the status list bit, and the resolution metadata — because a flag
   * nobody reads is not an enforcement.
   */
  deactivated: boolean;
  deactivated_at: string | null;
  deactivated_reason: string | null;
  /**
   * The layers this passport carried when it registered (R-096).
   *
   * Recorded because coverage is a question about the population the registry holds, and a registry that
   * did not keep the answer could only report on a list somebody handed it. Absent on records written
   * before this was kept, and an absent list is counted as a gap rather than assumed full.
   */
  layers?: LayerKey[];
  /**
   * A sanction the registry imposed on this DID (R-099): not the same thing as the passport declaring
   * itself suspended on its way out, which is R-032's state and the agent's own choice.
   *
   * `sanction_suspension` is imposed on an agent that did not choose it, it stops the agent acting while
   * it holds, and it is lifted with a record of who lifted it and on what basis. Absent on a record
   * written before the field existed, and absent means never sanctioned.
   */
  sanction?: SanctionState;
  /** The MTP quarter this DID last filed (R-099). Absent means it never filed one. */
  mtp_period?: string | null;
}

/** A suspension the registry imposed, with the record of its lift when it has one. */
export interface SanctionState {
  suspended: boolean;
  since: string | null;
  reason: string | null;
  authority: string | null;
  /** The lift, once it happens. A state that flips back with no record is worse than one that stays stuck. */
  lifted_at?: string | null;
  lifted_by?: string | null;
  lifted_on?: SanctionLiftBasis | null;
}

/** What a lift rests on. The filing that cleared it, or an authority's decision. */
export const SANCTION_LIFT_BASES = ["filing", "authority-decision"] as const;
export type SanctionLiftBasis = (typeof SANCTION_LIFT_BASES)[number];

/** The registry's own PUP register: the commitments it has admitted, and the nullifiers they carried. */
export interface PupState {
  commitments: { commitment: string; added_at: string }[];
  nullifiers: { value: string; kind: "entropy" | "device"; added_at: string }[];
}

export interface RegistryState {
  registry_did: string;
  next_index: number;
  records: Record<string, RegistryRecord>;
  /** DID -> the bit it asked for before it had a passport to register. */
  reservations: Record<string, number>;
  /** DID -> when that reservation was made, so a stale one can be released. */
  reservation_times?: Record<string, string>;
  /**
   * The PUP register this registry admits against (R-063). It is the registry's own record, not a copy of
   * anybody else's: every registration that proved a commitment absent adds that commitment here, so the next
   * agent with the same entropy has something to be absent from.
   */
  pup?: PupState;
  /**
   * Monotonic counter behind the trust list's `serial`. It is persisted so a restart cannot
   * reset it: a verifier that remembers the last serial it saw would otherwise read a fresh
   * process as a rollback.
   */
  trust_list_serial?: number;
  /** Monotonic serial of the published status list. */
  status_list_serial?: number;
  /**
   * Every registration, revocation and deactivation, in the order it happened, never edited.
   * The signed tree head over this list is what makes a second home for one DID provable rather
   * than merely suspicious.
   */
  log?: LogEntry[];
  /**
   * The credentials this L3 anchors, by the hash of their bytes (R-050). Anchoring is idempotent:
   * the same credential twice is one record, and a different credential is a different one.
   */
  anchors?: Record<string, VcAnchor>;
  /**
   * The reputation snapshots the oracle signed, by the snapshot's own id (R-050). The L3 keeps the
   * signed object, not a summary: a reader recomputes the numbers from the records it names.
   */
  snapshots?: Record<string, StoredSnapshot>;
  updated_at: string;
}

/**
 * What the server needs from a store. The JSON-file store and the SQLite store both implement
 * it, so the server never knows which one it has.
 */
export interface RegistryBackend {
  readonly dir: string;
  readonly registryDid: string;
  readonly identity: AgentIdentity;
  readonly adminToken: string;
  get(did: string): RegistryRecord | null;
  all(): RegistryRecord[];
  /** The commitments this registry has admitted, in the order they were added. */
  /**
   * Whether this store carries a PUP register at all. A store written before the register existed answers false,
   * and every route that depends on the register refuses rather than reporting an empty one.
   */
  pupStatePresent(): boolean;
  /**
   * Why this store's register cannot be trusted to say what is absent, or null when it can.
   *
   * A store that admitted agents before it kept a register has records and no commitments: reading its empty
   * register as the truth would tell every one of those agents' sources that it is absent, which is exactly the
   * duplicate the register exists to refuse (R-063, aggressive review: N3).
   */
  pupRegisterProblem(): string | null;
  pupCommitments(): { commitment: string; added_at: string }[];
  /** The nullifiers those commitments carried, entropy and device alike. */
  pupNullifiers(): { value: string; kind: "entropy" | "device"; added_at: string }[];
  /**
   * Record an admitted commitment and the nullifiers it carried. A commitment or nullifier already held is
   * refused: that is a second DID on the same entropy, which is the duplicate this register exists to catch.
   */
  recordPup(input: { commitment: string; nullifier: string; device_nullifier: string; now?: Date }): void;
  register(input: {
    did: string;
    kind: RegistryKind;
    issuerRole?: IssuerRole | null;
    passportHash: string;
    credentialsHash: string;
    c1Credential: string;
    didDocument: DidDocument;
    /** The layers the passport carried, which is what coverage is measured over (R-096). */
    layers?: LayerKey[];
    /** The proof of possession this registration was authorised by, kept for a verifier to check. */
    possession?: string | null;
    now?: Date;
    /**
     * The credentials hash of the record this registration was authorised against, or null when
     * there was none. The write lands only if the record is still that one: a possession check
     * made against one state must not authorise a write onto another (SECURITY-REVIEW-CRYPTO-STATE 4).
     * Omitted means unconditional, for trusted in-process callers.
     */
    expectedPrevious?: string | null;
  }): RegistryRecord;
  revoke(did: string, reason: string, now?: Date, authority?: RevocationAuthority | null): RegistryRecord;
  /** Take a DID out of circulation for good. Refuses an unknown DID. */
  deactivate(did: string, reason: string, now?: Date): RegistryRecord;
  /**
   * Suspend a DID under a sanction (R-099). Refuses a record that is revoked or deactivated: a sanction
   * on an agent that is already out of circulation is not a suspension, it is noise.
   */
  suspend(did: string, input: { reason: string; authority: string; now?: Date }): RegistryRecord;
  /**
   * Lift a suspension, recording who lifted it and on what basis. Refuses a DID that is not suspended:
   * a lift that was never imposed is not a lift.
   */
  liftSuspension(did: string, input: { by: string; basis: SanctionLiftBasis; now?: Date }): RegistryRecord;
  /** The MTP quarter this DID last filed, or null when it never has. */
  mtpPeriod(did: string): string | null;
  /** Record a filed MTP quarter. Refuses a DID that is not registered. */
  setMtpPeriod(did: string, period: string, now?: Date): RegistryRecord;
  /**
   * The bit this DID owns, assigning one if it has neither a record nor a reservation. A
   * passport must declare its status entry when it is issued, which is before it can be
   * registered, so the slot has to be reservable first.
   */
  reserve(did: string, now?: Date): number;
  /** The bit this DID would get, without assigning one. Null when nothing is reserved. */
  reservedIndex(did: string): number | null;
  /** How many bits are reserved or registered, which is what the status list has to hold. */
  reservedCount(): number;
  /**
   * Every index a reservation holds, registered or not. The list has to carry them all: an index
   * outlives the reservation that took it, because a credential issued with it may still be in the
   * world, and reusing an index would resurrect that credential (ninth pass, finding 5).
   */
  reservedIndexes(): number[];
  /**
   * The reservations this store holds, with their times. A checkpoint carries them because a
   * reservation is state the public log does not describe, and a promoted replica has to know which
   * bits are spoken for.
   */
  reservations(): { did: string; index: number; reserved_at: string | null }[];
  /** The next index this registry would hand out: the allocation high-water mark. */
  nextIndex(): number;
  /** Read detached checkpoint state from one store snapshot, without holding a lock across signing. */
  captureCheckpointState(): CheckpointSnapshot;
  /**
   * Drop reservations older than `cutoff` that never became a record, and say how many. A
   * reservation has to be open (the bit must exist before the passport that names it) and it must
   * not be permanent: otherwise 131 072 unauthenticated requests close a registry to new DIDs for
   * good (SECURITY-REVIEW-PRIVACY-DOS 4).
   */
  releaseStaleReservations(cutoff: Date): number;
  /** Drop one reservation, if it never became a record. True when something was released. */
  releaseReservation(did: string): boolean;
  /** The next trust-list serial: always higher than every one this registry has published. */
  bumpTrustListSerial(): number;
  /**
   * The next serial for a published status list. Monotonic for the life of the registry, so a
   * verifier that remembers the last one it saw can tell a replay from a republication.
   */
  bumpStatusListSerial(): number;
  /** The append-only log, in order. */
  logEntries(): LogEntry[];
  /** Append one entry to the log. */
  appendLog(entry: LogEntry): void;
  /**
   * Run a read-modify-write against the log with no other writer interleaving. The JSON store
   * holds its lock across the body; the SQLite store serializes its own writes, so it just runs it.
   */
  transaction<T>(body: () => T): T;
  /** Anchor a credential by its bytes (R-050). The same credential twice is one record. */
  putAnchor(anchor: VcAnchor): VcAnchor;
  /** The anchor for a credential's hash, or null. */
  getAnchor(vcHash: string): VcAnchor | null;
  anchors(): VcAnchor[];
  /**
   * Store a snapshot the oracle signed. Returns the reason it was refused, or null when stored:
   * a window has one snapshot, and an L3 does not take a state it has moved past.
   */
  putSnapshot(record: StoredSnapshot): { stored: boolean; reason: string | null };
  getSnapshot(id: string): StoredSnapshot | null;
  snapshots(): StoredSnapshot[];
}

/** A tiny persistent store: one JSON file, replaced atomically. */
export class RegistryStore implements RegistryBackend {
  readonly dir: string;
  private state: RegistryState;
  /** Non-zero while this instance holds the directory lock, so a nested call does not wait on it. */
  private lockDepth = 0;

  constructor(options: { dir: string }) {
    this.dir = options.dir;
    mkdirSync(this.dir, { recursive: true });
    const path = join(this.dir, REGISTRY_FILE);
    if (existsSync(path)) {
      this.state = JSON.parse(readFileSync(path, "utf8")) as RegistryState;
    } else {
      const identity = loadOrCreateRegistryIdentity(this.dir);
      this.state = {
        registry_did: identity.did,
        next_index: 0,
        records: {},
        reservations: {},
        trust_list_serial: 0,
        status_list_serial: 0,
        updated_at: new Date().toISOString(),
        // A store written by this build has the PUP register from the start, empty. Its absence is what tells an
        // older store apart from a new one that has admitted nobody, and the two must not be treated alike: one is
        // an empty register, the other is a register this build cannot read (aggressive review of cfe9e7a, 5).
        pup: { commitments: [], nullifiers: [] },
      };
      this.persist();
    }
    // Create the admin token at construction, so the operator finds it before the first write.
    loadOrCreateAdminToken(this.dir);
  }

  get identity(): AgentIdentity {
    return loadOrCreateRegistryIdentity(this.dir);
  }

  get registryDid(): string {
    return this.state.registry_did;
  }

  get adminToken(): string {
    return loadOrCreateAdminToken(this.dir);
  }

  get(did: string): RegistryRecord | null {
    const record = this.state.records[did];
    return record ? this.withHome(record) : null;
  }

  all(): RegistryRecord[] {
    return Object.values(this.state.records).map((record) => this.withHome(record));
  }

  pupStatePresent(): boolean {
    return this.state.pup !== undefined;
  }

  pupRegisterProblem(): string | null {
    if (this.state.pup === undefined) return null;
    const held = Object.keys(this.state.records).length;
    if (held > 0 && this.state.pup.commitments.length === 0) {
      return `this store holds ${held} registration${held === 1 ? "" : "s"} from before it kept a register, so its register cannot say which sources are already in use`;
    }
    return null;
  }

  pupCommitments(): { commitment: string; added_at: string }[] {
    return [...(this.state.pup?.commitments ?? [])];
  }

  pupNullifiers(): { value: string; kind: "entropy" | "device"; added_at: string }[] {
    return [...(this.state.pup?.nullifiers ?? [])];
  }

  recordPup(input: { commitment: string; nullifier: string; device_nullifier: string; now?: Date }): void {
    this.withLock(() => {
      const at = (input.now ?? new Date()).toISOString();
      const pup = this.state.pup ?? { commitments: [], nullifiers: [] };
      for (const [value, kind] of [
        [input.commitment, "commitment"],
        [input.nullifier, "entropy"],
        [input.device_nullifier, "device"],
      ] as const) {
        const held =
          kind === "commitment"
            ? pup.commitments.some((entry) => entry.commitment === value)
            : pup.nullifiers.some((entry) => entry.value === value);
        if (held) {
          throw new PassportError(
            `${value} is already in this registry's PUP register as a ${kind}: a second DID on the same source is the duplicate the register exists to catch`,
          );
        }
      }
      pup.commitments.push({ commitment: input.commitment, added_at: at });
      pup.nullifiers.push({ value: input.nullifier, kind: "entropy", added_at: at });
      pup.nullifiers.push({ value: input.device_nullifier, kind: "device", added_at: at });
      this.state.pup = pup;
      this.state.updated_at = at;
      this.persist();
    });
  }

  /** A record written before federation is homed at the registry that holds it. */
  private withHome(record: RegistryRecord): RegistryRecord {
    return record.home_registry ? record : { ...record, home_registry: this.state.registry_did };
  }

  bumpTrustListSerial(): number {
    return this.withLock(() => this.bumpTrustListSerialLocked());
  }

  private bumpTrustListSerialLocked(): number {
    const next = (this.state.trust_list_serial ?? 0) + 1;
    this.state.trust_list_serial = next;
    this.touch();
    return next;
  }

  bumpStatusListSerial(): number {
    return this.withLock(() => this.bumpStatusListSerialLocked());
  }

  private bumpStatusListSerialLocked(): number {
    const next = (this.state.status_list_serial ?? 0) + 1;
    this.state.status_list_serial = next;
    this.touch();
    return next;
  }

  logEntries(): LogEntry[] {
    return this.state.log ?? [];
  }

  /**
   * Append one entry. Persisted at once: a later write re-reads the file under the lock, and an
   * entry that was only in memory would be dropped by that reload (a vouch did exactly that).
   */
  appendLog(entry: LogEntry): void {
    this.withLock(() => this.appendLogLocked(entry));
  }

  private appendLogLocked(entry: LogEntry): void {
    const log = this.state.log ?? [];
    log.push(entry);
    this.state.log = log;
    this.persist();
  }

  /** Register a DID, or replace its record when the same DID registers again. */
  register(input: {
    did: string;
    kind: RegistryKind;
    issuerRole?: IssuerRole | null;
    passportHash: string;
    credentialsHash: string;
    c1Credential: string;
    didDocument: DidDocument;
    /** The layers the passport carried, which is what coverage is measured over (R-096). */
    layers?: LayerKey[];
    now?: Date;
    /**
     * The credentials hash of the record this registration was authorised against, or null when
     * there was none. The write lands only if the record is still that one: a possession check
     * made against one state must not authorise a write onto another (SECURITY-REVIEW-CRYPTO-STATE 4).
     * Omitted means unconditional, for trusted in-process callers.
     */
    expectedPrevious?: string | null;
  }): RegistryRecord {
    return this.withLock(() => this.registerLocked(input));
  }

  private registerLocked(input: {
    did: string;
    kind: RegistryKind;
    issuerRole?: IssuerRole | null;
    passportHash: string;
    credentialsHash: string;
    c1Credential: string;
    didDocument: DidDocument;
    layers?: LayerKey[];
    possession?: string | null;
    now?: Date;
    expectedPrevious?: string | null;
  }): RegistryRecord {
    const existing = this.state.records[input.did];
    assertExpectedPrevious(input, existing ?? null);
    if (existing?.deactivated) {
      throw new PassportError(
        `${input.did} is deactivated: deactivation is final, so this DID cannot register again`,
      );
    }
    const index = this.reserveLocked(input.did, input.now ?? new Date());
    const record: RegistryRecord = {
      did: input.did,
      kind: input.kind,
      issuer_role: input.issuerRole ?? existing?.issuer_role ?? null,
      registered_at: (input.now ?? new Date()).toISOString(),
      passport_hash: input.passportHash,
      credentials_hash: input.credentialsHash,
      c1_credential: input.c1Credential,
      did_document: input.didDocument,
      possession: input.possession ?? null,
      status_list_index: index,
      home_registry: this.state.registry_did,
      revoked: existing?.revoked ?? false,
      revoked_at: existing?.revoked_at ?? null,
      revoked_reason: existing?.revoked_reason ?? null,
      revoked_authority: existing?.revoked_authority ?? null,
      deactivated: existing?.deactivated ?? false,
      deactivated_at: existing?.deactivated_at ?? null,
      deactivated_reason: existing?.deactivated_reason ?? null,
      // A re-registration carries the layers it presented; one that presents none keeps what the record
      // already said rather than erasing the only evidence of what the passport held (R-096).
      ...(input.layers !== undefined && input.layers.length > 0
        ? { layers: [...input.layers] }
        : existing?.layers !== undefined
          ? { layers: [...existing.layers] }
          : {}),
    };
    this.state.records[input.did] = record;
    this.appendLogLocked({
      type: "registration",
      registry: this.state.registry_did,
      did: record.did,
      at: record.registered_at,
      kind: record.kind,
      home_registry: record.home_registry,
      passport_hash: record.passport_hash,
      credentials_hash: record.credentials_hash,
      status_list_index: record.status_list_index,
      ...(recoveryUse(input.c1Credential) !== null ? { recovery: recoveryUse(input.c1Credential) as RecoveryUse } : {}),
    });
    this.touch();
    return record;
  }

  revoke(did: string, reason: string, now: Date = new Date(), authority: RevocationAuthority | null = null): RegistryRecord {
    return this.withLock(() => this.revokeLocked(did, reason, now, authority));
  }

  private revokeLocked(did: string, reason: string, now: Date, authority: RevocationAuthority | null): RegistryRecord {
    const record = this.state.records[did];
    if (!record) throw new PassportError(`${did} is not registered`);
    record.revoked = true;
    record.revoked_at = now.toISOString();
    record.revoked_reason = reason;
    record.revoked_authority = authority;
    this.appendLogLocked({
      type: "revocation",
      registry: this.state.registry_did,
      did: record.did,
      at: record.revoked_at,
      reason,
      authority,
    });
    this.touch();
    return record;
  }

  deactivate(did: string, reason: string, now: Date = new Date()): RegistryRecord {
    return this.withLock(() => this.deactivateLocked(did, reason, now));
  }

  suspend(did: string, input: { reason: string; authority: string; now?: Date }): RegistryRecord {
    return this.withLock(() => {
      const record = this.state.records[did];
      if (!record) throw new PassportError(`${did} is not registered`);
      if (record.deactivated) throw new PassportError(`${did} is deactivated: a sanction on an agent out of circulation is not a suspension`);
      if (record.revoked) throw new PassportError(`${did} is revoked: a suspension of a revoked record says nothing a verifier can act on`);
      if (record.sanction?.suspended === true) {
        throw new PassportError(`${did} was suspended at ${record.sanction.since} by ${record.sanction.authority} and has not been lifted`);
      }
      const at = (input.now ?? new Date()).toISOString();
      record.sanction = { suspended: true, since: at, reason: input.reason, authority: input.authority, lifted_at: null, lifted_by: null, lifted_on: null };
      this.persist();
      return record;
    });
  }

  liftSuspension(did: string, input: { by: string; basis: SanctionLiftBasis; now?: Date }): RegistryRecord {
    return this.withLock(() => {
      const record = this.state.records[did];
      if (!record) throw new PassportError(`${did} is not registered`);
      if (record.sanction?.suspended !== true) throw new PassportError(`${did} is not suspended: there is nothing to lift`);
      const at = (input.now ?? new Date()).toISOString();
      record.sanction = { ...record.sanction, suspended: false, lifted_at: at, lifted_by: input.by, lifted_on: input.basis };
      this.persist();
      return record;
    });
  }

  mtpPeriod(did: string): string | null {
    return this.state.records[did]?.mtp_period ?? null;
  }

  setMtpPeriod(did: string, period: string, now: Date = new Date()): RegistryRecord {
    return this.withLock(() => {
      const record = this.state.records[did];
      if (!record) throw new PassportError(`${did} is not registered`);
      record.mtp_period = period;
      this.persist();
      return record;
    });
  }

  private deactivateLocked(did: string, reason: string, now: Date): RegistryRecord {
    const record = this.state.records[did];
    if (!record) throw new PassportError(`${did} is not registered`);
    if (!record.deactivated) {
      record.deactivated = true;
      record.deactivated_at = now.toISOString();
      record.deactivated_reason = reason;
      this.appendLogLocked({
        type: "deactivation",
        registry: this.state.registry_did,
        did: record.did,
        at: record.deactivated_at,
        reason,
      });
      this.touch();
    }
    return record;
  }

  reservedCount(): number {
    // A DID that registered after reserving holds both, and counting it twice made the list look
    // fuller than it is: enough, with a handful of registrations, to refuse a bit that was free.
    const registered = new Set(Object.keys(this.state.records));
    const reserved = Object.keys(this.state.reservations).filter((did) => !registered.has(did)).length;
    return registered.size + reserved;
  }

  reservedIndexes(): number[] {
    const indexes = new Set<number>();
    for (const record of Object.values(this.state.records)) indexes.add(record.status_list_index);
    for (const index of Object.values(this.state.reservations)) indexes.add(index);
    return [...indexes];
  }

  reservations(): { did: string; index: number; reserved_at: string | null }[] {
    const times = this.state.reservation_times ?? {};
    return Object.entries(this.state.reservations)
      .map(([did, index]) => ({ did, index, reserved_at: times[did] ?? null }))
      .sort((left, right) => left.index - right.index);
  }

  nextIndex(): number {
    return this.state.next_index;
  }

  captureCheckpointState(): CheckpointSnapshot {
    return this.withLock(() => structuredClone({
      registry_did: this.registryDid,
      next_index: this.nextIndex(),
      records: this.all(),
      reservations: this.reservations(),
      anchors: this.anchors(),
      snapshots: this.snapshots(),
      log: this.logEntries(),
    }));
  }

  reserve(did: string, now?: Date): number {
    return this.withLock(() => this.reserveLocked(did, now));
  }

  private reserveLocked(did: string, now: Date = new Date()): number {
    const record = this.state.records[did];
    if (record) return record.status_list_index;
    const held = this.state.reservations[did];
    if (held !== undefined) return held;
    const index = this.state.next_index;
    this.state.next_index += 1;
    this.state.reservations[did] = index;
    // The registry's clock, not the process's: a reservation's age is measured against the same
    // clock that decides whether it is stale.
    this.state.reservation_times = { ...(this.state.reservation_times ?? {}), [did]: now.toISOString() };
    this.touch();
    return index;
  }

  releaseStaleReservations(cutoff: Date): number {
    return this.withLock(() => {
      const times = this.state.reservation_times ?? {};
      let released = 0;
      for (const did of Object.keys(this.state.reservations)) {
        if (this.state.records[did]) continue;
        const at = times[did];
        if (at === undefined || new Date(at).getTime() > cutoff.getTime()) continue;
        delete this.state.reservations[did];
        delete times[did];
        released += 1;
      }
      if (released > 0) {
        this.state.reservation_times = times;
        this.touch();
      }
      return released;
    });
  }

  releaseReservation(did: string): boolean {
    return this.withLock(() => {
      if (this.state.records[did] || this.state.reservations[did] === undefined) return false;
      delete this.state.reservations[did];
      const times = this.state.reservation_times ?? {};
      delete times[did];
      this.state.reservation_times = times;
      this.touch();
      return true;
    });
  }

  reservedIndex(did: string): number | null {
    const record = this.state.records[did];
    if (record) return record.status_list_index;
    return this.state.reservations[did] ?? null;
  }

  /**
   * Run a read-modify-write under a lock file, so two registry processes sharing a directory cannot lose each
   * other's records (SECURITY-REVIEW 8), and roll the whole thing back when the body throws.
   *
   * The rollback is a snapshot of the state taken under the lock and restored before the error leaves this method.
   * Without it the body's writes stay in memory and the next persist writes them: a registration that was refused
   * after the record had been written would have written a record, which is exactly what the caller was told had not
   * happened (aggressive review of `cfe9e7a`, claim 2).
   */
  transaction<T>(body: () => T): T {
    return this.withLock(() => {
      const snapshot = structuredClone(this.state);
      try {
        const result = body();
        if (result instanceof Promise) {
          throw new PassportError(
            "a registry transaction body is synchronous: a promise would return before the write it describes, and a rollback could not undo what had not happened yet",
          );
        }
        return result;
      } catch (error) {
        this.state = snapshot;
        // The file is what the next process reads, so the rollback has to reach it, not only memory.
        this.persist();
        throw error;
      }
    });
  }

  private withLock<T>(body: () => T): T {
    // Re-entrant: a mutator takes the lock and then calls another one. Without this the second
    // attempt waits on the lock file this process already holds, and the write times out.
    if (this.lockDepth > 0) return body();
    this.lockDepth += 1;
    try {
      return withRegistryDirectoryLock(this.dir, () => {
        // Re-read under the lock: the file may have moved on since this process loaded it.
        this.reload();
        return body();
      });
    } finally {
      this.lockDepth -= 1;
    }
  }

  private touch(): void {
    this.state.updated_at = new Date().toISOString();
    this.persist();
  }

  /** Re-read the file from disk, so a write under the lock builds on the current state. */
  private reload(): void {
    const path = join(this.dir, REGISTRY_FILE);
    if (!existsSync(path)) return;
    this.state = JSON.parse(readFileSync(path, "utf8")) as RegistryState;
  }

  putAnchor(anchor: VcAnchor): VcAnchor {
    return this.withLock(() => {
      const anchors = this.state.anchors ?? {};
      const existing = anchors[anchor.vc_hash];
      if (existing) return existing;
      anchors[anchor.vc_hash] = anchor;
      this.state.anchors = anchors;
      this.touch();
      return anchor;
    });
  }

  getAnchor(vcHash: string): VcAnchor | null {
    return this.state.anchors?.[vcHash] ?? null;
  }

  anchors(): VcAnchor[] {
    return Object.values(this.state.anchors ?? {});
  }

  putSnapshot(record: StoredSnapshot): { stored: boolean; reason: string | null } {
    return this.withLock(() => {
      const snapshots = this.state.snapshots ?? {};
      const reason = snapshotRefusal(Object.values(snapshots), record);
      if (reason !== null) return { stored: false, reason };
      snapshots[record.snapshot_id] = record;
      this.state.snapshots = snapshots;
      this.touch();
      return { stored: true, reason: null };
    });
  }

  getSnapshot(id: string): StoredSnapshot | null {
    return this.state.snapshots?.[id] ?? null;
  }

  snapshots(): StoredSnapshot[] {
    return Object.values(this.state.snapshots ?? {});
  }

  private persist(): void {
    const path = join(this.dir, REGISTRY_FILE);
    const tmp = `${path}.${randomBytes(4).toString("hex")}.tmp`;
    writeFileSync(tmp, JSON.stringify(this.state, null, 2), { mode: 0o600 });
    renameSync(tmp, path);
  }
}

export function loadOrCreateRegistryIdentity(dir: string): AgentIdentity {
  const path = join(dir, REGISTRY_KEYS_FILE);
  if (existsSync(path)) {
    return identityFromFile(JSON.parse(readFileSync(path, "utf8")) as AgentKeyFile);
  }
  const identity = generateAgentIdentity();
  writeFileSync(path, JSON.stringify(keyFileFromIdentity(identity), null, 2), { mode: 0o600 });
  chmodSync(path, 0o600);
  return identity;
}

export function loadOrCreateAdminToken(dir: string): string {
  const path = join(dir, REGISTRY_ADMIN_FILE);
  if (existsSync(path)) {
    const existing = readFileSync(path, "utf8").trim();
    // An empty or whitespace-only token file is not "no token": every admin route compares a
    // header against it, and an absent header reads as the empty string. Refusing to start is the
    // only safe answer, because the alternative is a registry that authorises everyone
    // (SECURITY-REVIEW-OPS 1). A missing file is different and is created below.
    if (existing.length === 0) {
      throw new PassportError(
        `${path} is empty: a registry with an empty admin token would authorise every admin route to a caller who sends no Authorization header at all. Write a token into it, or delete the file to have one generated`,
      );
    }
    return existing;
  }
  const token = randomBytes(24).toString("base64url");
  writeFileSync(path, `${token}\n`, { mode: 0o600 });
  chmodSync(path, 0o600);
  return token;
}


/**
 * The bearer token on a request, or null when there is none.
 *
 * `(header ?? "")` made an absent header indistinguishable from an empty one, which is only a
 * problem if the stored token is empty too - and it must never be (SECURITY-REVIEW-OPS 1). Null
 * here means "no credential presented", and a caller comparing it fails whatever the stored token
 * is.
 */
function adminTokenFrom(request: { headers: { authorization?: string } }): string | null {
  const header = request.headers.authorization;
  if (typeof header !== "string" || header.length === 0) return null;
  const token = header.replace(/^Bearer\s+/i, "").trim();
  return token.length === 0 ? null : token;
}

/** True only when the request presents the registry's admin token, and there is one to present. */
/**
 * Compare a presented token with the expected one without leaking where they differ.
 *
 * Hashing first is what makes the comparison fixed-length: `timingSafeEqual` refuses buffers of
 * different lengths, and the length of a token is not the secret.
 */
export function tokenMatches(presented: string | null, expected: string): boolean {
  if (presented === null) return false;
  return timingSafeEqual(
    createHash("sha256").update(presented).digest(),
    createHash("sha256").update(expected).digest(),
  );
}

function isAdmin(store: { adminToken: string }, request: { headers: { authorization?: string } }): boolean {
  const presented = adminTokenFrom(request);
  const expected = store.adminToken;
  if (presented === null || expected.trim().length === 0) return false;
  return tokenMatches(presented, expected);
}


export interface ReplicationOptions {
  /**
   * The bearer token a replica presents to `GET /replication/checkpoint`.
   *
   * A separate token, not the admin token: a replica reads state and does nothing else, and the
   * admin token buys revocation and deactivation. Unset means the route does not exist, so a registry
   * that never replicates exposes nothing new.
   */
  token?: string;
  /** Serve this registry as a read-only replica of another one. */
  replica?: {
    /** The primary's base URL, the one its replicas reach. */
    primaryUrl: string;
    /** The registry DID this replica follows, stated by the operator. */
    primaryDid: string;
    /**
     * The primary's verification key, multibase, pinned by the operator.
     *
     * This is the whole trust anchor. A checkpoint carries the registry's card, and a card is
     * self-signed: without a pin a replica would believe whatever key the checkpoint it just fetched
     * named, which is no check at all.
     */
    primaryKey: string;
    /** The replication token the primary issued for this replica. */
    token: string;
    /** Certificate authorities to trust for the primary's TLS. */
    ca?: string | string[];
    /** How often to fetch. Default 15 seconds. */
    pollSeconds?: number;
    /** How long the primary may go unanswered before `/ready` fails. Default 60 seconds. */
    maxStaleSeconds?: number;
    /** How old the served checkpoint may be before `/ready` fails. Default 120 seconds. */
    maxLagSeconds?: number;
    /** Per-fetch timeout. Default 5 seconds. */
    timeoutMs?: number;
  };
}

/**
 * What a registry writes when the operator gave it no logger: the decisions that matter for an audit, and nothing
 * per request. A registration decision, an empty-register acceptance and an error are worth a line in whatever
 * collects the service's output; the request log is for an operator who asked for one, because a busy registry
 * would otherwise write a line per request into a stream nobody configured.
 */
export function defaultRegistryLogger(record: Record<string, unknown>): void {
  const msg = typeof record.msg === "string" ? record.msg : "";
  const level = record.level;
  if (level !== "error" && !msg.startsWith("pup")) return;
  process.stderr.write(`${JSON.stringify(record)}\n`);
}

export interface RegistryServerOptions {
  dir: string;
  /**
   * Replication, off unless an operator asks for it (docs/REGISTRY-REPLICATION-DESIGN.md).
   *
   * A primary sets `token` and serves signed checkpoints to whoever holds it; a replica sets
   * `replica` and serves reads from the last checkpoint it verified. Neither is on by default: a
   * registry that replicates nothing exposes no checkpoint route and needs no pinned key.
   */
  replication?: ReplicationOptions;
  /**
   * The token an operator reads `/metrics` with, when this registry has no admin token to read them with.
   *
   * A read-only replica administers nothing, so it holds no admin token and could not authenticate anyone. This is
   * a token for reading counters and nothing else: it authorises no route, names no DID, and is compared in constant
   * time like any other. Unset means `/metrics` is 401 for everyone, which is the safe default. (SECURITY: F3)
   */
  metricsToken?: string;
  /**
   * How long a federated verification may take before this registry gives up on it, in milliseconds.
   *
   * A request that holds a worker while a registry it must reach accepts the socket and never answers is a way to
   * spend the registry's capacity from outside. Unset uses the verifier's default. (SECURITY: F8)
   */
  verifyDeadlineMs?: number;
  /**
   * DIDs that may act as this registry's operator, and DIDs it recognises as guards. A signed
   * request from one of these carries the authority the shared admin token used to carry on its own,
   * and unlike the token it says which party acted (docs/REGISTRY-CLIENT-AUTH-DESIGN.md).
   */
  operatorDids?: string[];
  guardDids?: string[];
  /**
   * Whether the shared admin token is still accepted. On by default for one migration window, with a
   * warning on every use: it says someone holds a string, not who they are.
   */
  allowAdminToken?: boolean;
  /**
   * Require a reservation to be signed by the key its C1 names. **On by default**: a reservation
   * spends a bit of a bounded list, and an open one lets an anonymous party occupy bits until the TTL.
   * Turning it off is a deliberate downgrade, and the only thing that bounds reservations then is the
   * rate limit and the cap (docs/REGISTRY-CLIENT-AUTH-DESIGN.md §7).
   */
  requireSignedReservations?: boolean;
  /**
   * The oracle cards this registry will store a reputation snapshot from, by the oracle's DID (R-050).
   *
   * The card comes from the operator and never from the request: a snapshot is worth what its
   * signer is worth, and a registry that accepted whatever card arrived with the snapshot would let
   * the sender choose who speaks for the network. Empty means this registry has no oracle, and it
   * says so rather than storing a snapshot it cannot check.
   */
  oracleCards?: Record<string, string>;
  /** Defaults to the JSON-file store. Pass a SqliteRegistryStore for the database backend. */
  store?: RegistryBackend;
  port?: number;
  /** Opt into a separate admin listener, always bound to 127.0.0.1. Zero selects a free port. */
  adminPort?: number;
  host?: string;
  /** Base URL the registry publishes in its identifiers. Derived from the port when omitted. */
  publicBaseUrl?: string;
  /**
   * How long `POST /migrate/admit` waits on the source registry it fetches the card and the ledger's receipt
   * from. A destination that hangs on an unreachable source is a destination that has stopped answering, so
   * the deadline is here rather than in the caller.
   */
  migrationSourceTimeoutMs?: number;
  /**
   * Where a structured record of each request goes. One object per request, with the request id,
   * the route, the status and how long it took: the shape a log pipeline can index without
   * parsing prose. Omitted means no request logging, which is what the tests want.
   */
  logger?: (record: Record<string, unknown>) => void;
  /**
   * The verifier for a proof of unique possession (R-063). The proving system lives in `zk/`, so it is plugged in
   * here rather than imported: a registry started without one refuses every first registration, which is the
   * fail-closed direction. `zk/src/registry-verifier.ts` is the implementation that ships with this repository.
   */
  pupProofVerifier?: PupProofVerifier;
  /** The bound on concurrent and per-DID registrations. Defaults to four at a time and ten a minute per DID. */
  proofGate?: { maxInFlight?: number; perKeyMax?: number; perKeyWindowMs?: number; nowMs?: () => number };
  /**
   * Set only by the test fixtures, and only alongside `pupProofVerifier`. A stand-in verifier accepts proofs it did
   * not check, so a production process that has one is a process admitting agents on nothing: this refuses to start
   * when `NODE_ENV` is `production` and the flag is set.
   */
  allowFixturePupVerifier?: boolean;
  /**
   * The freshness policy this registry applies to status lists when it verifies a passport
   * online, in seconds. Unset means the registry, like any verifier, accepts a list until the
   * list's own `exp`. Set it to make the service refuse a stale list on the caller's behalf.
   */
  maxStatusListAgeSeconds?: number;
  /**
   * How many DIDs this registry will hold, and therefore how many bits its status list carries.
   * Defaults to the list's own capacity; reservations past it are refused with 507.
   */
  maxRegistrations?: number;
  /**
   * How often the registry republishes its status list, in seconds. The list is re-signed
   * when its contents change and otherwise at this interval, so its `iat` says when the copy
   * was published rather than when it was asked for. Default 60.
   */
  statusListRefreshSeconds?: number;
  /** Per-client request limit. Pass `false` to turn it off. Default 120 a minute. */
  rateLimit?: RateLimitOptions | false;
  /**
   * The proxies in front of this registry, by address or IPv4 range: the same list `--trusted-proxy` fills.
   *
   * Two things read it. The rate limiter keys on the client the proxy names, and a credentialed request that
   * arrived over plain HTTP counts as protected when the proxy in front of it says the client's leg was HTTPS -
   * because a platform that terminates TLS at its edge never hands this process the encrypted socket, and the
   * only thing that can speak for that leg is the proxy. An address outside this list speaks for nothing.
   */
  trustedProxies?: string[];
  /**
   * How many bits one block of the status list holds. The list grows in whole blocks as indices
   * are handed out, so a registry that has been running for years still publishes a list that
   * carries every index it ever assigned. Default 131072, a multiple of 8.
   */
  statusListCapacity?: number;
  /**
   * How long a DID's contest is remembered, so a repeat claim inside the window is not logged
   * again. Default one hour.
   */
  contestWindowSeconds?: number;
  /**
   * How many contest entries the log will hold. Past this, a refusal is still a refusal and the DID
   * still reads contested, but nothing more is written - and `counters.contests.suppressed` in
   * `/metrics` says how many were not, so an operator sees the cap rather than discovering it as a
   * monitor that stopped working. Default 1000.
   */
  maxContestEntries?: number;
  /**
   * Serve over HTTPS with this certificate and key (PEM).
   *
   * Off by default because a registry on 127.0.0.1 has nothing to protect; a registry that
   * another registry can reach turns it on, and the verifier on the other side trusts the
   * certificate's authority through `ca` on `verifyFederatedPassport` / `RegistryDirectory`.
   */
  tls?: { cert: string | Buffer; key: string | Buffer };
  /**
   * The registries this one accepts, published as its signed trust list at `/trustlist`.
   *
   * This is the registry's whole federation policy, and it is the only thing a verifier needs
   * to decide whether a passport homed somewhere else is acceptable here. An empty list — the
   * default — says this registry accepts its own registrations and nobody else's.
   */
  trust?: RegistryEndpoint[];
  /** How long a published trust list stays valid. Default 24 hours. */
  trustListValiditySeconds?: number;
  /**
   * How many trust-list hops this registry follows when it verifies a passport homed at
   * another registry. Default 3, the same default a standalone verifier uses.
   */
  maxTrustChainDepth?: number;
  /**
   * How many issuers one registered DID may vouch for. Spent for good: a vouch is a record, so the
   * budget does not refill. Default 3. The registry's own DID, vouching through the admin token,
   * is the anchor and is not budgeted.
   */
  vouchBudget?: number;
  /**
   * How long a reservation lives before it is released, in seconds. Default 900. A reservation
   * exists so a DID can name its bit before it has a passport; it must not be permanent, or 131 072
   * open requests close the registry to new DIDs for good (SECURITY-REVIEW-PRIVACY-DOS 4).
   */
  reservationTtlSeconds?: number;
  /**
   * The attesting parties this registry accepts when it verifies a passport, from its own
   * configuration. Default: only itself. There is no global root; a different verifier lists
   * different parties.
   */
  acceptedAttesters?: string[];
  /**
   * Certificate authorities to trust when this registry calls another one.
   *
   * Two registries that know each other usually do not have public certificates, so the CA that
   * signed the other side's certificate goes here. Without it a registry that serves HTTPS is
   * unreachable to this one, and the verification fails closed with the certificate error.
   */
  ca?: string | string[];
  /** Refuse a registry endpoint that is not HTTPS when verifying a passport homed elsewhere. */
  requireHttps?: boolean;
  now?: () => Date;
}

export interface RunningRegistry {
  url: string;
  /**
   * The address the main listener actually bound.
   *
   * With `port: 0` the operating system chooses, and this is the only place that knows what it chose:
   * a caller that pre-reserves a port to pass in has to close its socket first, and another process
   * can take the port in that window.
   */
  bound: { host: string; port: number };
  /** Loopback admin endpoint when listener separation is enabled. */
  adminUrl?: string;
  registryDid: string;
  listId: string;
  trustListId: string;
  store: RegistryBackend;
  /**
   * Stop accepting new work and wait for the requests already in flight.
   *
   * With `timeoutMs`, a request still running when the deadline passes is abandoned and the promise
   * resolves anyway: a shutdown that hangs is worse than one that drops a straggler. While
   * draining, `GET /ready` answers 503, which is what tells a load balancer to send the next
   * request somewhere else.
   *
   * `delayMs` is the window in which that answer is still reachable: the port stays open and
   * serves everything, but `/ready` says 503, so a load balancer has time to notice before the
   * socket closes. Zero closes the port at once.
   */
  close(options?: { timeoutMs?: number; delayMs?: number }): Promise<void>;
  /** True once `close()` has been called: in-flight work finishes, `/ready` answers 503. */
  readonly draining: boolean;
  /**
   * What the log reader has done since this registry started, counted rather than timed.
   *
   * `leafHashesComputed` is the work the head and the log actually cost: the cache means answering
   * a head with no new entries adds nothing, and answering one after N appends adds N. A test can
   * assert that, where a wall-clock figure only says how busy the machine was.
   */
  readonly logWork: { leafHashesComputed: number; merkleRootsComputed: number };
}

interface Reply {
  status: number;
  body: unknown;
}

export interface RateLimitOptions {
  /** Length of the counting window in milliseconds. */
  windowMs: number;
  /** Requests one client may make inside any window of that length. */
  max: number;
  /**
   * Addresses whose `X-Forwarded-For` is believed: the proxies in front of this service.
   *
   * Empty by default, which means the header is ignored entirely — a client that could set its
   * own key would dodge the limit by setting a new one on every request. Each entry is an
   * address (`10.0.0.5`), an IPv4 range (`10.0.0.0/8`) or an IPv6 address (`::1`); anything else
   * is refused when the server starts, because a proxy list that silently does not match is
   * worse than no list.
   */
  trustedProxies?: string[];
  /** Injected clock in milliseconds, for tests. Default `Date.now`. */
  nowMs?: () => number;
}

/**
 * 120 requests a minute per client, which is generous for a person and not for a script.
 * The limit is per source address, or per `X-Forwarded-For` entry when the request arrives from
 * a configured proxy.
 */
export const DEFAULT_RATE_LIMIT: RateLimitOptions = { windowMs: 60_000, max: 120 };

/**
 * Read a trusted-proxy list at start-up.
 *
 * The list is only useful if a typo fails loudly here: a range the parser cannot read would
 * otherwise leave the rate limit keying on a header the client writes, which is a limit that does
 * not exist. The CLI calls this before it binds, so a bad entry is a refused start rather than a
 * surprise later.
 */
export function assertTrustedProxyList(values: string[]): void {
  for (const value of values) parseTrustedProxy(value);
}

/** One address or IPv4 range, parsed once at start-up. */
interface TrustedProxy {
  address: string;
  /** Null for an exact address; otherwise the number of leading bits that must match. */
  bits: number | null;
  network: number | null;
}

function parseTrustedProxy(value: string): TrustedProxy {
  const text = value.trim();
  const slash = text.indexOf("/");
  if (slash === -1) {
    if (net.isIP(text) === 0) {
      throw new PassportError(`a trusted proxy must be an IP address or an IPv4 range, got ${JSON.stringify(value)}`);
    }
    return { address: normalizeAddress(text), bits: null, network: null };
  }
  const address = text.slice(0, slash);
  const bits = Number(text.slice(slash + 1));
  if (net.isIP(address) !== 4 || !Number.isInteger(bits) || bits < 0 || bits > 32) {
    throw new PassportError(
      `a trusted proxy range must be IPv4 with a prefix length from 0 to 32, got ${JSON.stringify(value)}`,
    );
  }
  const octets = address.split(".").map(Number);
  const network =
    (((octets[0] as number) << 24) | ((octets[1] as number) << 16) | ((octets[2] as number) << 8) | (octets[3] as number)) >>> 0;
  return { address: normalizeAddress(address), bits, network };
}

/** `::ffff:127.0.0.1` and `127.0.0.1` are the same client: Node reports both. */
function normalizeAddress(value: string): string {
  const lower = value.toLowerCase();
  return lower.startsWith("::ffff:") && net.isIP(lower.slice(7)) === 4 ? lower.slice(7) : lower;
}

function addressInRange(address: string, proxy: TrustedProxy): boolean {
  const normalized = normalizeAddress(address);
  if (proxy.bits === null || proxy.network === null) return normalized === proxy.address;
  if (net.isIP(normalized) !== 4) return false;
  const octets = normalized.split(".").map(Number);
  const value =
    (((octets[0] as number) << 24) | ((octets[1] as number) << 16) | ((octets[2] as number) << 8) | (octets[3] as number)) >>> 0;
  const mask = proxy.bits === 0 ? 0 : (0xffffffff << (32 - proxy.bits)) >>> 0;
  return (value & mask) === (proxy.network & mask);
}

/**
 * Which address a request is counted against.
 *
 * With no trusted proxies configured this is the socket address, full stop: `X-Forwarded-For`
 * is whatever the client typed. With proxies configured, the header is believed only when the
 * request came from one of them, and then the rightmost entry that is not itself a trusted proxy
 * is the client — the last hop a proxy we trust actually observed.
 */
export function clientKey(
  remoteAddress: string | undefined,
  forwardedFor: string | string[] | undefined,
  trustedProxies: TrustedProxy[],
): string {
  const peer = remoteAddress ?? "unknown";
  if (trustedProxies.length === 0) return normalizeAddress(peer);
  if (!trustedProxies.some((proxy) => addressInRange(peer, proxy))) return normalizeAddress(peer);
  const header = Array.isArray(forwardedFor) ? forwardedFor.join(",") : forwardedFor;
  if (!header) return normalizeAddress(peer);
  const chain = header
    .split(",")
    .map((entry) => entry.trim())
    .filter((entry) => entry !== "");
  for (let index = chain.length - 1; index >= 0; index -= 1) {
    const hop = chain[index] as string;
    if (net.isIP(hop) === 0) continue;
    if (!trustedProxies.some((proxy) => addressInRange(hop, proxy))) return normalizeAddress(hop);
  }
  return normalizeAddress(chain[0] ?? peer);
}

/**
 * Whether a request carrying credentials arrived over a transport that protects them.
 *
 * Three ways to be allowed, and one way to look allowed without being it:
 *
 * - the socket itself is TLS, which is a registry serving its own certificate;
 * - both ends of the socket are loopback, which is a registry behind a proxy on the same machine;
 * - the peer is a configured trusted proxy **and** that proxy says the client's leg was HTTPS.
 *
 * The last one is what a platform that terminates TLS at its edge needs, and it is the one that can be forged:
 * `X-Forwarded-Proto` is a header any client can write, so it is believed only when the connection carrying it
 * comes from an address in `--trusted-proxy`. A peer outside that list claiming HTTPS is exactly the case this
 * function exists to refuse, and it is tested that way.
 */
export function credentialTransportAllowed(input: {
  tls: boolean;
  localAddress?: string | undefined;
  remoteAddress?: string | undefined;
  forwardedProto?: string | string[] | undefined;
  trustedProxies: readonly string[];
}): boolean {
  if (input.tls) return true;
  const loopback = [input.localAddress, input.remoteAddress].every(
    (address) => address !== undefined && isLoopbackAddress(address),
  );
  if (loopback) return true;
  const peer = input.remoteAddress;
  if (peer === undefined) return false;
  const trusted = input.trustedProxies.map(parseTrustedProxy);
  if (!trusted.some((proxy) => addressInRange(peer, proxy))) return false;
  const header = Array.isArray(input.forwardedProto) ? input.forwardedProto[0] : input.forwardedProto;
  const first = typeof header === "string" ? header.split(",")[0]?.trim().toLowerCase() : undefined;
  return first === "https";
}

/**
 * A sliding-window counter per client: the timestamps of the last `max` requests, dropped once
 * they age out of the window.
 *
 * A fixed window lets a client spend a full budget twice across the boundary — 120 requests at
 * 59.9 s and 120 more at 60.1 s — which is exactly the burst the limit exists to stop. Keeping
 * the timestamps answers the same question exactly, at one array per active client.
 */
/**
 * The bound on how many registrations a registry will verify at once, and how often one connection may ask (R-063).
 *
 * A proof of unique possession costs about a second of verification on the server, and `/register` is
 * unauthenticated: without a bound, anyone can spend that second as fast as they can open connections. The gate
 * admits `maxInFlight` verifications and refuses the rest immediately with 503 and a retry hint - a bounded queue
 * that answers is better than an unbounded one that stalls, and a refusal costs nothing but the refusal. The second
 * limit is per connection: an agent that asks ten times in a minute is either broken or probing, and both are
 * answered the same way. It is keyed on the connection and not on the DID the request claims, because the claimant
 * chooses that DID on every request and a fresh one would reset the count (aggressive review: N4).
 */
export class ProofGate {
  private inFlight = 0;
  /** Bounded by `maxKeys`: a flood of distinct connections must not grow this without limit (N4). */
  private readonly perKey = new Map<string, number[]>();
  private readonly maxKeys: number;
  private readonly maxInFlight: number;
  private readonly perKeyMax: number;
  private readonly perKeyWindowMs: number;
  private readonly nowMs: () => number;
  /** Refusals by reason, so an operator can see what is being turned away and why. */
  readonly refusals = { busy: 0, per_key: 0 };

  constructor(options: { maxInFlight?: number; perKeyMax?: number; perKeyWindowMs?: number; nowMs?: () => number; maxKeys?: number } = {}) {
    this.maxInFlight = options.maxInFlight ?? 4;
    this.maxKeys = options.maxKeys ?? 10_000;
    this.perKeyMax = options.perKeyMax ?? 10;
    this.perKeyWindowMs = options.perKeyWindowMs ?? 60_000;
    this.nowMs = options.nowMs ?? Date.now;
  }

  /** Null when the work may start, otherwise the status and body to answer with. */
  admit(key: string): { status: number; body: Record<string, unknown> } | null {
    const now = this.nowMs();
    const cutoff = now - this.perKeyWindowMs;
    const stamps = (this.perKey.get(key) ?? []).filter((at) => at > cutoff);
    if (stamps.length >= this.perKeyMax) {
      this.perKey.set(key, stamps);
      this.refusals.per_key += 1;
      return {
        status: 429,
        body: {
          error: `${key} has asked for ${stamps.length} registrations in ${Math.round(this.perKeyWindowMs / 1000)} seconds, and the limit is ${this.perKeyMax}`,
          retry_after_seconds: Math.max(1, Math.ceil((stamps[0]! + this.perKeyWindowMs - now) / 1000)),
          reason: "per_key",
        },
      };
    }
    if (this.inFlight >= this.maxInFlight) {
      this.refusals.busy += 1;
      return {
        status: 503,
        body: {
          error: `this registry verifies ${this.maxInFlight} registrations at a time and all of them are in flight: a proof of unique possession costs a second of verification, so the rest are refused rather than queued`,
          retry_after_seconds: 1,
          reason: "busy",
        },
      };
    }
    stamps.push(now);
    // Re-inserting moves the key to the end, which is what makes this the least-recently-used order the eviction
    // below relies on.
    this.perKey.delete(key);
    this.perKey.set(key, stamps);
    while (this.perKey.size > this.maxKeys) {
      const oldest = this.perKey.keys().next();
      if (oldest.done === true) break;
      this.perKey.delete(oldest.value);
    }
    this.inFlight += 1;
    return null;
  }

  /**
   * How many keys the map holds right now.
   *
   * The bound is a trade, and an honest one: evicting the oldest key forgets its count, so a client willing to spend
   * ten thousand distinct connections can reset its own window. Ten thousand connections is already the flood the
   * in-flight bound is refusing, and the alternative - remembering every key a stranger ever used - is the memory
   * growth the bound exists to stop.
   */
  keysHeld(): number {
    return this.perKey.size;
  }

  /** Called when the work the gate admitted is done, whatever its outcome. */
  release(): void {
    if (this.inFlight > 0) this.inFlight -= 1;
  }
}

class RateLimiter {
  private readonly hits = new Map<string, number[]>();
  private readonly trustedProxies: TrustedProxy[];

  constructor(private readonly options: RateLimitOptions) {
    this.trustedProxies = (options.trustedProxies ?? []).map(parseTrustedProxy);
  }

  /** The key this request is counted against. */
  keyFor(remoteAddress: string | undefined, forwardedFor: string | string[] | undefined): string {
    return clientKey(remoteAddress, forwardedFor, this.trustedProxies);
  }

  /** Null when the request may proceed, otherwise the seconds to wait. */
  check(key: string, nowMs: number): number | null {
    const cutoff = nowMs - this.options.windowMs;
    let stamps = this.hits.get(key);
    if (!stamps) {
      stamps = [];
      this.hits.set(key, stamps);
    } else {
      let expired = 0;
      while (expired < stamps.length && (stamps[expired] as number) <= cutoff) expired += 1;
      if (expired > 0) stamps.splice(0, expired);
    }
    if (stamps.length >= this.options.max) {
      const oldest = stamps[0] as number;
      return Math.max(1, Math.ceil((oldest + this.options.windowMs - nowMs) / 1000));
    }
    stamps.push(nowMs);
    if (this.hits.size > 4096) this.prune(nowMs);
    return null;
  }

  private prune(nowMs: number): void {
    const cutoff = nowMs - this.options.windowMs;
    for (const [key, stamps] of this.hits) {
      if (stamps.length === 0 || (stamps[stamps.length - 1] as number) <= cutoff) this.hits.delete(key);
    }
  }
}

function json(reply: ServerResponse, result: Reply): void {
  const body = JSON.stringify(result.body, null, 2);
  reply.writeHead(result.status, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
  });
  reply.end(body);
}

function escapeHtml(value: unknown): string {
  return String(value)
    // A bidi override or a control character survives HTML escaping and then lies to the reader:
    // it reverses the tail of a name in the page the project offers to a person. Printed as its
    // code point, it says what it is.
    .replace(/[\u0000-\u001F\u007F-\u009F\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/g, (character) => `\\u${character.charCodeAt(0).toString(16).padStart(4, "0").toUpperCase()}`)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function html(response: ServerResponse, status: number, title: string, body: string): void {
  response.writeHead(status, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
  response.end(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(title)} — Seshat registry</title>
<style>
  :root { color-scheme: light dark; }
  body { font: 16px/1.5 system-ui, sans-serif; margin: 2rem auto; max-width: 60rem; padding: 0 1rem; }
  table { border-collapse: collapse; width: 100%; margin: 1rem 0; }
  th, td { text-align: left; padding: .4rem .5rem; border-bottom: 1px solid #8884; vertical-align: top; }
  td { font-family: ui-monospace, monospace; font-size: .85rem; word-break: break-all; }
  textarea { width: 100%; font-family: ui-monospace, monospace; font-size: .85rem; }
  button { margin-top: .5rem; padding: .5rem 1rem; }
  .verdict { font-weight: 600; }
  .verdict.good { color: #157f3b; }
  .verdict.bad { color: #b3261e; }
  .meta { font-family: ui-monospace, monospace; font-size: .85rem; word-break: break-all; }
  pre { overflow: auto; background: #8881; padding: 1rem; }
</style>
</head>
<body>
${body}
</body>
</html>`);
}

/**
 * The federation part of a verdict, for the browser surface.
 *
 * A passport homed at another registry is judged by that registry, so the page has to show
 * which one it was, how it was reached and what each check said. Without this the page would
 * say "valid" and leave out the half of the answer that came from somewhere else.
 */
function federationBlock(federation: OnlineVerdict["federation"]): string {
  if (!federation) return "";
  const rows = federation.checks
    .map(
      (check) => `<tr><td>${escapeHtml(check.id)}</td><td>${check.status === "pass" ? "pass" : check.status === "fail" ? "<strong>failed</strong>" : "skipped"}</td><td>${escapeHtml(check.detail)}</td></tr>`,
    )
    .join("\n");
  const chain = federation.chain.length > 0 ? federation.chain.map((did) => escapeHtml(did)).join(" → ") : "none";
  return `<h2>Federation</h2>
      <ul>
        <li>home registry: ${escapeHtml(federation.home_registry ?? "none named")}</li>
        <li>reached at: ${escapeHtml(federation.home_url ?? "not reached")}</li>
        <li>chain: ${chain}</li>
      </ul>
      <table><thead><tr><th>Check</th><th>State</th><th>Detail</th></tr></thead><tbody>${rows}</tbody></table>`;
}

async function readText(request: IncomingMessage, limit = 2 * 1024 * 1024): Promise<string> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of request) {
    const buffer = chunk as Buffer;
    size += buffer.length;
    if (size > limit) throw new PassportError("request body is too large");
    chunks.push(buffer);
  }
  return Buffer.concat(chunks).toString("utf8");
}

/**
 * Whether this request may make this call, and who made it.
 *
 * A signed request is checked first: the signature is over the method, path, query, body hash, this
 * registry's DID, an instant and a nonce, so it says which DID acted and cannot be replayed. The
 * shared admin token is still accepted when `allowAdminToken` is on, and then the caller is recorded
 * as the operator with no DID - which is exactly the limitation it has.
 */
interface CallerVerdict {
  ok: boolean;
  did: string | null;
  /** "signed", "http-signature" or "admin-token": how the caller proved itself, for the log. */
  via: "signed" | "http-signature" | "admin-token" | "none";
  problems: string[];
}

/**
 * The body as it arrived, kept for the signature check.
 *
 * A signature over a body is over the bytes that were sent, so a verifier cannot rebuild them from
 * the parsed value and still be checking the same thing. `readBody` is the one place that sees them.
 */
const rawBodies = new WeakMap<IncomingMessage, Buffer>();

function rawBodyOf(request: IncomingMessage): Buffer | null {
  return rawBodies.get(request) ?? null;
}

/** How many verifications one process runs at once before it starts answering 503. (F8) */
const MAX_CONCURRENT_VERIFICATIONS = 8;

/** The largest /verify body this registry reads. A passport that does not fit is not one it can check. (F6) */
const VERIFY_MAX_BODY_BYTES = 256 * 1024;

/**
 * The first member name that appears twice in one object, or null.
 *
 * `JSON.parse` keeps the last of two members with the same name and says nothing, so a body that carries a forged
 * `credentials` followed by the real one reads to every check downstream as the body with only the second one in it.
 * Two parties that disagree about which member counts is the whole trick, so the body is refused rather than
 * resolved: the answer here is "this document says two things", not "the last one wins". (SECURITY: F4)
 */
function duplicateMemberPath(text: string): string | null {
  let i = 0;
  const bad = (): never => {
    throw new PassportError("request body is not valid JSON");
  };
  const ws = (): void => {
    while (i < text.length && (text[i] === " " || text[i] === "\t" || text[i] === "\n" || text[i] === "\r")) i += 1;
  };
  const string = (): string => {
    const start = i;
    i += 1;
    while (i < text.length) {
      const c = text[i];
      if (c === "\\") {
        i += 2;
        continue;
      }
      if (c === '"') {
        i += 1;
        return JSON.parse(text.slice(start, i)) as string;
      }
      i += 1;
    }
    return bad();
  };
  const value = (path: string): string | null => {
    ws();
    const c = text[i];
    if (c === "{") {
      i += 1;
      const seen = new Set<string>();
      ws();
      if (text[i] === "}") {
        i += 1;
        return null;
      }
      for (;;) {
        ws();
        if (text[i] !== '"') return bad();
        const key = string();
        const here = path === "" ? key : `${path}.${key}`;
        if (seen.has(key)) return here;
        seen.add(key);
        ws();
        if (text[i] !== ":") return bad();
        i += 1;
        const nested = value(here);
        if (nested !== null) return nested;
        ws();
        if (text[i] === ",") {
          i += 1;
          continue;
        }
        if (text[i] === "}") {
          i += 1;
          return null;
        }
        return bad();
      }
    }
    if (c === "[") {
      i += 1;
      ws();
      if (text[i] === "]") {
        i += 1;
        return null;
      }
      for (let n = 0; ; n += 1) {
        const nested = value(`${path}[${n}]`);
        if (nested !== null) return nested;
        ws();
        if (text[i] === ",") {
          i += 1;
          continue;
        }
        if (text[i] === "]") {
          i += 1;
          return null;
        }
        return bad();
      }
    }
    if (c === '"') {
      string();
      return null;
    }
    const literal = /^(?:-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null)/.exec(text.slice(i));
    if (literal === null) return bad();
    i += literal[0].length;
    return null;
  };
  return value("");
}

async function readBody(request: IncomingMessage, limit = 2 * 1024 * 1024): Promise<unknown> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of request) {
    const buffer = chunk as Buffer;
    size += buffer.length;
    if (size > limit) throw new PassportError("request body is too large");
    chunks.push(buffer);
  }
  if (chunks.length === 0) {
    rawBodies.set(request, Buffer.alloc(0));
    return null;
  }
  const raw = Buffer.concat(chunks);
  rawBodies.set(request, raw);
  const text = raw.toString("utf8");
  const duplicate = duplicateMemberPath(text);
  if (duplicate !== null) {
    throw new PassportError(`request body names ${duplicate} twice in one object; a document that says two things is refused`);
  }
  try {
    return JSON.parse(text) as unknown;
  } catch {
    throw new PassportError("request body is not valid JSON");
  }
}

/** Re-exported so callers that imported it from here keep working; it lives in issue.ts. */
export { credentialsHash };

/**
 * Fill in every issuer card the passport does not carry but this registry knows.
 *
 * Used at registration as well as at verification: a passport whose guild is registered
 * here should not be refused because the presenter did not ship the guild's card, which is
 * the whole reason a registry exists.
 */
/** A card's identity, for telling "the same card" from "a different card for the same DID". */
function cardFingerprint(credential: string): string | null {
  try {
    const payload = decodeLayerCredential(credential);
    const archive = (payload.layer as C1CoreIdentity).key_archive ?? [];
    const keys = archive
      .map((entry) => (typeof entry?.public_key_multibase === "string" ? entry.public_key_multibase : ""))
      .filter((key) => key !== "")
      .sort();
    return hashOf({ did: payload.iss, keys });
  } catch {
    return null;
  }
}

function enrichWithKnownCards(
  store: RegistryBackend,
  passport: PassportEnvelope,
  registryCard?: string,
): { enriched: PassportEnvelope; cardsAdded: string[]; cardConflicts: { did: string; resolution: string }[] } {
  const enriched: PassportEnvelope = { ...passport, issuers: { ...(passport.issuers ?? {}) } };
  const cardsAdded: string[] = [];
  const cardConflicts: { did: string; resolution: string }[] = [];
  if (registryCard) {
    const presented = enriched.issuers[store.registryDid];
    if (presented !== undefined && presented !== registryCard) {
      cardConflicts.push({
        did: store.registryDid,
        resolution: "this registry's own card was used instead of the one the presenter shipped",
      });
    }
    enriched.issuers[store.registryDid] = registryCard;
  }
  for (const credential of Object.values(passport.credentials)) {
    if (typeof credential !== "string") continue;
    let issuer: string | null = null;
    try {
      issuer = decodeLayerCredential(credential).iss;
    } catch {
      continue;
    }
    if (typeof issuer !== "string") continue;
    if (issuer === store.registryDid) continue;
    const record = store.get(issuer);
    if (!record) continue;
    // The registry's own record for a DID beats any card the presenter shipped for it. A
    // presenter-supplied card used to win, which is how a forged card impersonated a
    // registered issuer (SECURITY-REVIEW §1).
    const presented = enriched.issuers[issuer];
    if (presented === undefined) {
      cardsAdded.push(issuer);
    } else {
      const ours = cardFingerprint(record.c1_credential);
      const theirs = cardFingerprint(presented);
      if (ours !== null && theirs !== null && ours !== theirs) {
        cardConflicts.push({
          did: issuer,
          resolution: "the card this registry holds for that DID was used instead of the one the presenter shipped",
        });
      }
    }
    enriched.issuers[issuer] = record.c1_credential;
  }
  return { enriched, cardsAdded, cardConflicts };
}

/**
 * Start the registry. Returns once it is listening, with the URL it can be reached at.
 *
 * Nothing here is behind a framework: a `node:http` server, a switch on method and path, and
 * a store. That is deliberate — the point of this phase is that the service runs, not that a
 * framework was chosen.
 */
const ADMIN_PATHS = new Set(["/revoke", "/deactivate", "/status/release", "/vouch/anchor", "/migrate/admit"]);

/** The verification key a card carries, as a JWK, for checking a sender's signature. */
function verificationKeyFromCard(card: string): Record<string, unknown> | null {
  try {
    const body = JSON.parse(Buffer.from(card.split(".")[1] as string, "base64url").toString("utf8")) as {
      layer?: { cryptographic_keys?: { verification_key?: { public_key_multibase?: unknown } } };
    };
    const multibase = body.layer?.cryptographic_keys?.verification_key?.public_key_multibase;
    if (typeof multibase !== "string") return null;
    return publicJwkFromMultibase(multibase) as unknown as Record<string, unknown>;
  } catch {
    return null;
  }
}

/** The key-agreement key a DID document publishes, which is where a DIDComm reply is addressed. */
function agreementKeyFromDocument(document: DidDocument, did: string): RecipientKey | null {
  const keys = document.verificationMethod ?? [];
  for (const method of keys) {
    const entry = method as { id?: unknown; publicKeyJwk?: Record<string, unknown>; publicKeyMultibase?: unknown };
    // A document may publish the key either way; both are DID Core, and this build writes multibase.
    let jwk: Record<string, unknown> | null = entry.publicKeyJwk ?? null;
    if (jwk === null && typeof entry.publicKeyMultibase === "string") {
      try {
        jwk = publicJwkFromMultibase(entry.publicKeyMultibase) as unknown as Record<string, unknown>;
      } catch {
        jwk = null;
      }
    }
    if (jwk === null || jwk.crv !== "X25519") continue;
    const kid = typeof entry.id === "string" ? entry.id : `${did}#${String(entry.id)}`;
    return { kid, publicKeyJwk: jwk };
  }
  return null;
}

/**
 * Everything a registration needs from the server it runs in: the store, the registry's own card, its status
 * list, and the clock.
 *
 * Extracted so that a migration's admission can register an agent through the same path a first registration
 * takes, rather than a second copy of these checks that would drift from this one the first time either
 * changed. `/register` and `/migrate/admit` both end here, and the rules are the ones `/register` always had.
 */
export interface RegistrationContext {
  store: RegistryBackend;
  registryCard: string | undefined;
  listId: () => string;
  clock: () => Date;
  publicBaseUrl: string;
  fetcher: StatusListFetcher;
  trustedRegistries: RegistryEndpoint[];
  recordContest: (did: string, reason: string) => void;
  /** The verifier for a proof of unique possession. Absent means every registration is refused (R-063). */
  verifyPupProof?: PupProofVerifier;
  /** Where a record of a registration decision goes, when the service was given a logger. */
  log?: (record: Record<string, unknown>) => void;
}

/** The body `POST /migrate/admit` reads: the four phases' objects, and the registration they authorise. */
export interface MigrationAdmitRequest {
  subject?: unknown;
  passport?: unknown;
  did_document?: unknown;
  possession?: unknown;
  kind?: unknown;
  issuer_role?: unknown;
  export_credential?: unknown;
  intent?: unknown;
  calibration?: unknown;
  oracle_card?: unknown;
  source_url?: unknown;
  source_parameters?: unknown;
  destination_parameters?: unknown;
  source_snapshot?: unknown;
  destination_network?: unknown;
  history?: unknown;
  beliefs?: unknown;
  cards?: unknown;
  /** The proof of unique possession this admission carries: a migration is a first registration at the destination. */
  pup?: unknown;
  /** The agent's own approval of this admission: the destination's act, agreed by the party it moves (R-063). */
  approval?: unknown;
}

/** The body `/register` reads, and the shape `/migrate/admit` hands this function. */
export interface RegistrationRequest {
  passport?: PassportEnvelope;
  did_document?: DidDocument;
  kind?: RegistryKind;
  issuer_role?: IssuerRole;
  possession?: unknown;
  /**
   * The proof that this agent's entropy source is absent from this registry's PUP register (R-063), with the
   * device binding the claim is joined to. Registration is refused without it: the paper's "creating a passport
   * requires a PUP" is applied here rather than only built.
   */
  pup?: unknown;
}

/**
 * Register a passport: shape, subject, document, possession, home, status entry, and the passport itself, in
 * that order, then the write.
 *
 * Returns the status and body the route sends. The checks are not restated here - they are the ones the
 * registration route has always applied, moved so that two callers share one implementation.
 */
/** The registry's PUP register, rebuilt from its own records. */
export function pupRegisterFrom(store: RegistryBackend): PupRegister {
  const register = new PupRegister();
  for (const entry of store.pupCommitments()) register.add(entry.commitment, new Date(entry.added_at));
  for (const entry of store.pupNullifiers()) register.addNullifier(entry.value, new Date(entry.added_at));
  return register;
}

export interface RegistrationPupVerdict {
  ok: boolean;
  status: number;
  error: string;
  details?: string[];
  commitment: string;
  nullifier: string;
  device_nullifier: string;
  /** True when the accepted proof was the empty-register case, which is worth a log line of its own. */
  empty_register?: boolean;
}

/**
 * Check the PUP proof a registration carries (R-063).
 *
 * What is checked, and why in this order: the statement is built from what this registry knows and what the
 * passport says, never from what the caller claims - the root and the size are the register's own, the device key
 * hash is recomputed from the key in the C1, and the DID's two halves are the subject's. The proof is then checked
 * against exactly those public inputs, so a proof about another register, another device or another DID fails
 * there rather than in a comparison the caller could have written.
 *
 * The DID binding is inside the circuit: it recomputes sha3-256 of the entropy and asserts both halves, which is
 * what stops a squatter from proving that its own source is absent and then claiming someone else's DID. A
 * registry that was started without a verifier refuses every registration, because taking a proof on trust is the
 * hole this closes.
 */
export async function verifyRegistrationPup(options: {
  store: RegistryBackend;
  subject: string;
  c1: C1CoreIdentity;
  pup: unknown;
  now: Date;
  verify?: PupProofVerifier;
}): Promise<RegistrationPupVerdict> {
  const refuse = (status: number, error: string, details?: string[]): RegistrationPupVerdict => ({
    ok: false,
    status,
    error,
    ...(details === undefined ? {} : { details }),
    commitment: "",
    nullifier: "",
    device_nullifier: "",
  });
  let proof: PupProof;
  try {
    proof = readPupProof(options.pup);
  } catch (error) {
    return refuse(422, error instanceof Error ? error.message : "the proof of unique possession is not readable", [
      "`seshat register` builds it from the agent's own entropy and the registry's published register; GET /pup/root and GET /pup/proof?commitment=<hex> are what any other client builds it from",
    ]);
  }
  if (options.verify === undefined) {
    return refuse(503, "this registry has no verifier for a proof of unique possession, so it cannot admit a passport it has not checked", [
      "start it with the ZK package's verifier (`pupProofVerifier`): a registry that took the proof on trust would be admitting exactly what R-063 refuses",
    ]);
  }
  const verificationKey = options.c1.cryptographic_keys?.verification_key;
  if (verificationKey === undefined) {
    return refuse(422, "the passport's C1 carries no verification key, so there is no device to bind the proof to");
  }
  let deviceKeyHashValue: string;
  try {
    const carriedKey = verificationKey as { public_key_jwk?: Record<string, unknown>; public_key_multibase?: string };
    if (typeof carriedKey.public_key_multibase === "string") {
      deviceKeyHashValue = deviceKeyHash(publicJwkFromMultibase(carriedKey.public_key_multibase) as unknown as Record<string, unknown>);
    } else if (carriedKey.public_key_jwk !== undefined) {
      deviceKeyHashValue = deviceKeyHash(carriedKey.public_key_jwk);
    } else {
      return refuse(422, "the passport's C1 carries a verification key in no form this registry can hash");
    }
  } catch (error) {
    return refuse(422, `the device key in the C1 cannot be hashed: ${error instanceof Error ? error.message : "?"}`);
  }
  if (!options.store.pupStatePresent()) {
    return refuse(409, "this registry's store predates the PUP register, so it cannot check a proof against one", [
      NO_REGISTER_ROUTE,
    ]);
  }
  const registerProblem = options.store.pupRegisterProblem();
  if (registerProblem !== null) {
    return refuse(409, registerProblem, [NO_REGISTER_ROUTE]);
  }
  const register = pupRegisterFrom(options.store);
  if (register.size() >= 2 ** PUP_TREE_DEPTH) {
    // The register is the tree the proof is checked against, and a tree of this depth holds a fixed number of
    // leaves. Refusing here is a refusal with a name; letting the registration through would produce a proof about
    // a register that cannot hold the commitment it is adding.
    return refuse(507, `this registry's PUP register is full: it holds ${register.size()} commitments, and its tree holds ${2 ** PUP_TREE_DEPTH}`, [
      "a registry whose register is full cannot admit another source; the operator's route is a larger register, which is a new tree and a new root",
    ]);
  }
  let statement: PupProofStatement;
  try {
    statement = {
      root: register.root(),
      size: register.size(),
      nullifier: proof.nullifier,
      device_key_hash: deviceKeyHashValue,
      ...didHalves(options.subject),
      commitment: proof.commitment,
    };
  } catch (error) {
    return refuse(422, error instanceof Error ? error.message : "the statement cannot be built");
  }
  let verified: boolean;
  try {
    verified = await options.verify({
      proof: Buffer.from(proof.proof, "base64"),
      publicInputs: pupPublicInputs(statement),
    });
  } catch (error) {
    return refuse(422, `the proof of unique possession could not be checked: ${error instanceof Error ? error.message : "?"}`);
  }
  if (!verified) {
    return refuse(
      422,
      "the proof of unique possession does not verify against this registry's register and this passport",
      [
        "the proof has to be about this registry's root and size, the device key in the C1, and a DID that is sha3-256 of the entropy it was made from",
      ],
    );
  }
  return {
    ok: true,
    status: 201,
    error: "",
    commitment: proof.commitment,
    nullifier: proof.nullifier,
    device_nullifier: deviceNullifier(deviceKeyHashValue),
    ...(register.size() === 0 ? { empty_register: true } : {}),
  };
}

export async function registerPassport(
  context: RegistrationContext,
  body: RegistrationRequest | null,
): Promise<{ status: number; body: Record<string, unknown> }> {
  const respond = (result: { status: number; body: Record<string, unknown> }): { status: number; body: Record<string, unknown> } => result;
  if (!body?.passport || !body.did_document) {
    return respond({ status: 400, body: { error: "passport and did_document are required" } });
  }
  // Shape first: this route is unauthenticated, and indexing into a body nobody has checked
  // is how a missing field became a 500 carrying an internal exception (SECURITY-REVIEW-FUZZ 6).
  const shape = validateEnvelopeShell(body.passport);
  if (!shape.ok) {
    return respond({
      status: 422,
      body: { error: "the passport is not shaped like a passport", issues: shape.issues.slice(0, 10) },
    });
  }
  const kind: RegistryKind = body.kind === "issuer" ? "issuer" : "agent";
  const c1 = body.passport.credentials.C1_core_identity;
  if (typeof c1 !== "string") {
    return respond({ status: 422, body: { error: "passport has no C1_core_identity" } });
  }
  let c1Payload: C1CoreIdentity;
  let declaredStatus: CredentialStatus | null = null;
  let signedHome: string | null = null;
  try {
    const decoded = decodeLayerCredential(c1);
    c1Payload = decoded.layer as C1CoreIdentity;
    const home = (decoded.seshat as { home_registry?: unknown }).home_registry;
    signedHome = typeof home === "string" ? home : null;
    // The status entry sits beside `layer` in the credential, not inside it: it is a
    // property of the credential, not of the claims the layer makes.
    declaredStatus = (decoded.credentialStatus as CredentialStatus | undefined) ?? null;
  } catch (error) {
    return respond({
      status: 422,
      body: { error: `C1 is not readable: ${error instanceof Error ? error.message : "?"}` },
    });
  }
  const subject = c1Payload.did;
  if (typeof subject !== "string" || !isDidSeshat(subject)) {
    return respond({ status: 422, body: { error: "C1 does not name a did:seshat subject" } });
  }
  if (body.did_document.id !== subject) {
    return respond({
      status: 422,
      body: { error: `the DID document is for ${body.did_document.id}, not ${subject}` },
    });
  }
  const documentVerdict = await verifyDidDocument(body.did_document);
  if (!documentVerdict.valid) {
    return respond({
      status: 422,
      body: { error: "DID document does not verify", errors: documentVerdict.errors },
    });
  }
  const previous = context.store.get(subject);
  if (previous?.deactivated) {
    return respond({
      status: 409,
      body: {
        error: `${subject} is deactivated: deactivation is final, so this DID cannot register again`,
      },
    });
  }

  // A registration has to be authorised by a key. Self-consistency is not authorisation:
  // anyone can build a passport that verifies about someone else's DID, which is how a
  // record could be taken over (SECURITY-REVIEW §2). A first registration is signed by
  // the key in the C1 it presents; replacing a record is signed by a key in the card
  // that record already holds, so only the holder can rotate its own registration.
  if (typeof body.possession !== "string" || body.possession === "") {
    return respond({
      status: 422,
      body: {
        error:
          "registration needs a proof of possession: sign the registration with the DID's verification key and send it as `possession` (`seshat registry register` and RegistryClient.register do this from the identity's key file)",
      },
    });
  }
  const possession = await verifyRegistrationPossession({
    possession: body.possession,
    did: subject,
    passport: body.passport,
    authorizingCard: previous?.c1_credential ?? c1,
    presentedCard: c1,
    didDocument: body.did_document,
    kind,
    issuerRole: body.issuer_role ?? null,
    now: context.clock(),
  });
  if (!possession.valid) {
    if (previous) {
      // A DID is public, so somebody else can arrive first with a passport of their own.
      // The record stays, and the competing claim is written into the log where it can be
      // seen: a contested DID is a fact about the record, not a quiet 409 (SECURITY-REVIEW-2 5).
      context.recordContest(
        subject,
        `a registration was refused because it was not signed by a key in the card this DID is registered under: ${possession.errors.join("; ")}`,
      );
      return respond({
        status: 409,
        body: {
          error: `${subject} is already registered, and only a key in the card it is registered under can replace that record: ${possession.errors.join("; ")}`,
          possession: possession.errors,
          contested: true,
          note: "this claim has been recorded in the registry's log as a contest: the DID now reads as contested, and a verifier that checks this registry is told so",
        },
      });
    }
    return respond({
      status: 403,
      body: {
        error: `the proof of possession does not authorise this registration: ${possession.errors.join("; ")}`,
        possession: possession.errors,
      },
    });
  }

  // The proof has to be signed for this registry. A statement naming another home is a
  // claim about a home this registry is not, and storing it would put a record in the log
  // the DID never authorised here - the raw material for the copy attack the verifier now
  // refuses, refused at the door instead (eleventh pass).
  if (possession.homeRegistry !== null && possession.homeRegistry !== context.store.registryDid) {
    return respond({
      status: 409,
      body: {
        error: `the proof of possession was signed for ${possession.homeRegistry}, not for this registry (${context.store.registryDid}): a registration here is authorised by a statement naming this registry as its home`,
        possession_home: possession.homeRegistry,
        registry: context.store.registryDid,
      },
    });
  }

  // One home per DID. Accepting a passport that names another registry as its home
  // would create exactly the disagreement federation exists to prevent, and accepting
  // one whose metadata and C1 disagree would host a passport no verifier will take.
  const declaredHome = body.passport.passport_meta?.issuing_registry ?? null;
  if (declaredHome !== signedHome) {
    return respond({
      status: 422,
      body: {
        error: `passport_meta names ${declaredHome ?? "no registry"} as the home registry, but the passport's own C1 credential names ${signedHome ?? "none"}`,
      },
    });
  }
  if (declaredHome !== null && declaredHome !== context.store.registryDid) {
    return respond({
      status: 409,
      body: {
        error: `${subject} names ${declaredHome} as its home registry, but this registry is ${context.store.registryDid}: a DID has one home, and this one is not here`,
      },
    });
  }
  const documentHome = body.did_document.seshat?.home_registry ?? null;
  if (documentHome !== declaredHome) {
    return respond({
      status: 422,
      body: {
        error: `the DID document names ${documentHome ?? "no home registry"}, but the passport names ${declaredHome ?? "none"}: the two have to agree, or the document would let a verifier resolve this DID somewhere else`,
      },
    });
  }

  // A passport this registry accepts must say where its status lives, and it must be
  // here: a status entry pointing somewhere else leaves this registry unable to take
  // the DID out of circulation, which is the whole point of the entry.
  const index = context.store.reservedIndex(subject);
  if (index === null) {
    return respond({
      status: 422,
      body: {
        error: `${subject} has no reserved status entry: reserve its bit first (POST /status/reserve), then issue the passport with that entry`,
      },
    });
  }
  const declared = declaredStatus;
  if (!declared) {
    return respond({
      status: 422,
      body: {
        error:
          "the passport declares no status entry: a credential this registry accepts must say where its status can be checked, or it can never be revoked",
      },
    });
  }
  if (declared.statusListCredential !== context.listId()) {
    return respond({
      status: 422,
      body: {
        error: `the passport's status entry names ${declared.statusListCredential}, but this registry publishes ${context.listId()}`,
      },
    });
  }
  if (declared.statusListIndex !== String(index)) {
    return respond({
      status: 422,
      body: {
        error: `the passport's status entry names index ${declared.statusListIndex}, but this DID's bit is ${index}`,
      },
    });
  }

  // The passport must verify, with the registry's own cards filled in and its own
  // list checked: a passport whose bit is already set does not get to register.
  const { enriched } = enrichWithKnownCards(context.store, body.passport, context.registryCard);
  const verdict = await verifyPassport(enriched, {
    statusLists: context.fetcher,
    now: context.clock(),
    // This registry's own list, and the registries on its trust list, are lists a verifier
    // here can check a home-less passport against (SECURITY-REVIEW-CRYPTO-STATE 8).
    knownRegistries: [context.store.registryDid, ...context.trustedRegistries.map((entry) => entry.did)],
    // Registration is what creates the binding, so no passport can carry one here: this DID is not in the register
    // yet and the binding endpoint answers 404 for it. This is the only place a skipped binding is not a doubtful
    // identity, and the only caller that passes false - every reader of a passport, including this registry's own
    // `/verify`, expects one. (SECURITY: F1, F5)
    expectRegistryBinding: false,
  });
  if (!verdict.valid) {
    return respond({
      status: 422,
      body: { error: "passport does not verify", errors: verdict.errors },
    });
  }
  if (verdict.subject?.did !== subject) {
    return respond({
      status: 422,
      body: { error: `the passport verifies as ${verdict.subject?.did ?? "nothing"}, not ${subject}` },
    });
  }

  // --- R-063: no passport without a proof of unique possession -------------------------------------------------
  // The paper makes a PUP a condition of creating a passport, and until now this registry built the mechanism and
  // never asked for it: POST /register accepted an agent that had proved nothing. The gate is fail-closed - a
  // missing proof, one that does not verify, one about another register, or one joined to another device is a
  // refusal that names which.
  //
  // A first registration is the one that creates the passport, and it is the one R-063 is about. Replacing a
  // record this registry already holds is not a creation: the DID is in the register already, and asking it to
  // prove its own source absent would refuse every rotation of credentials it is entitled to make.
  const pup =
    previous === null
      ? await verifyRegistrationPup({
          store: context.store,
          subject,
          c1: c1Payload,
          pup: body.pup,
          now: context.clock(),
          ...(context.verifyPupProof === undefined ? {} : { verify: context.verifyPupProof }),
        })
      : { ok: true, status: 201, error: "", commitment: "", nullifier: "", device_nullifier: "" };
  if (!pup.ok) {
    return respond({ status: pup.status, body: { error: pup.error, ...(pup.details === undefined ? {} : { details: pup.details }) } });
  }


  // The record and the register's entry are written in one transaction, and the nullifiers are checked inside it.
  // Before this, the record was written first and the register second, so a duplicate source was refused after the
  // record had already landed: a registration that was told "no" had still written a record, which is the state a
  // refusal must never leave behind (aggressive review of cfe9e7a, findings 2 and 3).
  // The root the proof was checked against, captured before the write: the log records what the register looked like
  // when it accepted this source as well as what it looks like now.
  const registerRootBefore = previous === null ? pupRegisterFrom(context.store).root() : null;
  // Narrowed here because the closure below is not where TypeScript keeps the shape check's narrowing.
  const carriedPassport = body.passport;
  const carriedDocument = body.did_document;
  const carriedPossession = body.possession;
  let record: RegistryRecord;
  try {
    record = context.store.transaction(() => {
      if (previous === null) {
        const held = context.store.pupNullifiers();
        for (const [value, kind] of [
          [pup.nullifier, "entropy"],
          [pup.device_nullifier, "device"],
        ] as const) {
          if (held.some((entry) => entry.value === value && entry.kind === kind)) {
            throw new RegistrationConflict(
              `${value} is already in this registry's PUP register as a ${kind}: a second DID on the same source is the duplicate the register exists to catch`,
            );
          }
        }
        if (context.store.pupCommitments().some((entry) => entry.commitment === pup.commitment)) {
          throw new RegistrationConflict(
            `${pup.commitment} is already in this registry's PUP register: this source has registered here before`,
          );
        }
      }
      const written = context.store.register({
        expectedPrevious: previous?.credentials_hash ?? null,
        did: subject,
        kind,
        issuerRole: body.issuer_role ?? null,
        passportHash: carriedPassport.passport_meta.passport_hash,
        credentialsHash: credentialsHash(carriedPassport),
        c1Credential: c1,
        didDocument: carriedDocument,
        layers: LAYER_KEYS.filter((layer) => typeof carriedPassport.credentials[layer] === "string"),
        possession: carriedPossession,
        now: context.clock(),
      });
      if (previous === null) {
        context.store.recordPup({
          commitment: pup.commitment,
          nullifier: pup.nullifier,
          device_nullifier: pup.device_nullifier,
          now: context.clock(),
        });
      }
      return written;
    });
  } catch (error) {
    if (error instanceof RegistrationConflict) {
      return respond({ status: 409, body: { error: error.message, registered: false } });
    }
    if (error instanceof PassportError) {
      return respond({ status: 409, body: { error: error.message, registered: false } });
    }
    throw error;
  }
  // Logged after the write, with the result: a record of a decision that was not taken would be worse than no
  // record, and the empty-register case is worth naming because it is the one acceptance that rests on this
  // registry having admitted nobody (aggressive review of cfe9e7a, 6).
  context.log?.({
    ts: context.clock().toISOString(),
    level: "info",
    msg: "pup-registered",
    registry_did: context.store.registryDid,
    subject,
    commitment: pup.commitment,
    nullifier: pup.nullifier,
    device_nullifier: pup.device_nullifier,
    register_root_before: registerRootBefore,
    register_root: pupRegisterFrom(context.store).root(),
    register_size: pupRegisterFrom(context.store).size(),
    empty_register: pup.empty_register === true,
    replacement: previous !== null,
  });
  return respond({
    status: 201,
    body: {
      registered: true,
      did: record.did,
      kind: record.kind,
      status_list_index: record.status_list_index,
      status_entry: statusEntry(context.listId(), record.status_list_index),
      credentials_hash: record.credentials_hash,
      document_url: `${context.publicBaseUrl}/did/seshat/${record.did.slice("did:seshat:".length)}`,
    },
  });
}

export async function startRegistryServer(options: RegistryServerOptions): Promise<RunningRegistry> {
  mkdirSync(options.dir, { recursive: true });
  const serveLock = acquireRegistryServeLock(options.dir);
  try {
    return await startLockedRegistryServer(options, serveLock);
  } catch (error) {
    serveLock.release();
    throw error;
  }
}

async function startLockedRegistryServer(options: RegistryServerOptions, serveLock: RegistryServeLock): Promise<RunningRegistry> {
  const { adminPort } = options;
  if (adminPort !== undefined && (!Number.isInteger(adminPort) || adminPort < 0 || adminPort > 65_535)) {
    throw new PassportError("adminPort must be an integer between 0 and 65535");
  }
  if (adminPort !== undefined && options.requireHttps && !options.tls) {
    throw new PassportError("a separate admin listener with requireHttps needs TLS configured on the registry itself");
  }
  const replicaConfig = options.replication?.replica;
  if (replicaConfig !== undefined && options.store !== undefined) {
    throw new PassportError("a replica does not write: its state comes from its primary, so it takes no store");
  }
  const store: RegistryBackend =
    options.store ??
    (replicaConfig !== undefined
      ? new ReplicaStore({ dir: options.dir, registryDid: replicaConfig.primaryDid, serveLock })
      : new RegistryStore({ dir: options.dir }));
  const replicaStore: ReplicaStore | null = replicaConfig !== undefined ? (store as ReplicaStore) : null;

  // One number for "how many DIDs can this registry hold": the list is published at the same
  // size reservations are bounded by, so an assigned index always has a bit.
  // Two different numbers, and conflating them was the bug: the **live** bound is how many records
  // and unexpired reservations the registry will hold at once, and the **list** is how many bits it
  // publishes. A released reservation frees the live slot and never frees its index - reusing an
  // index would resurrect the credential that used it - so indices keep climbing while the live
  // count stays bounded, and a fixed-size list eventually cannot carry them. The list therefore
  // grows in blocks: every index has a bit, whatever the registry's lifetime (ninth pass, finding 5).
  const maxLive = options.maxRegistrations ?? statusListCapacity;
  const listBlock = options.statusListCapacity ?? statusListCapacity;
  if (!Number.isInteger(listBlock) || listBlock <= 0 || listBlock % 8 !== 0) {
    throw new PassportError("statusListCapacity must be a positive multiple of 8");
  }

  if (options.allowFixturePupVerifier === true && process.env.NODE_ENV === "production") {
    throw new Error(
      "a registry started with allowFixturePupVerifier in production would admit agents on a proof nothing checked: the stand-in verifier is for tests, and a production registry takes the zk package's verifier",
    );
  }
  const limiter = options.rateLimit === false ? null : new RateLimiter(options.rateLimit ?? DEFAULT_RATE_LIMIT);
  // The two routes that verify a proof are the ones a stranger can make expensive, so they are the ones with a
  // bound on how many run at once and how often one DID may ask (R-063, aggressive review of cfe9e7a).
  const proofGate = new ProofGate(options.proofGate ?? {});
  if (options.pupProofVerifier === undefined && testStandInAllowed()) {
    options = { ...options, pupProofVerifier: testStandInPupVerifier, allowFixturePupVerifier: true };
  }
  /**
   * The key this registry signs with. A replica holds none: it serves the primary's signed bytes, so
   * a path that reaches for a signing identity on one is a bug and says so instead of inventing one.
   */
  const signingIdentity = (): AgentIdentity => {
    if (replicaStore !== null) {
      throw new PassportError("this registry is a read-only replica: it signs nothing and issues nothing");
    }
    return store.identity;
  };
  const clock = options.now ?? (() => new Date());
  let publicBaseUrl = options.publicBaseUrl ?? "";

  const listId = (): string => replicaStore?.installedCheckpoint()?.statusListId ??
    `${publicBaseUrl.replace(/\/+$/, "")}/statuslist`;
  /**
   * The size of the list this registry publishes: whole blocks, large enough for the highest index
   * it has ever handed out. It only grows, so a verifier that read the list once is never shown a
   * shorter one, and an index is never out of range.
   */
  const listBits = (nextIndex: number): number => Math.max(listBlock, Math.ceil(nextIndex / listBlock) * listBlock);
  const trustListId = (): string => `${publicBaseUrl.replace(/\/+$/, "")}/trustlist`;

  // The registries this one accepts. Validated at start-up rather than at request time: a
  // registry that cannot parse its own trust list should not claim to publish one.
  const trustedRegistries: RegistryEndpoint[] = (options.trust ?? []).map((entry) =>
    registryEndpoint(entry.did, entry.url, entry.max_path_length),
  );

  // The registry's own C1 credential, so a verifier can resolve the key that signs its
  // status list. It is published, not secret: it is the registry's public identity.
  let primaryCard: string | undefined;
  if (replicaStore === null) {
    primaryCard = await issueLayerCredential({
      layer: "C1_core_identity",
      payload: sampleC1(signingIdentity(), { ...SAMPLE_SCRIBE, name: "Seshat Registry", version: "0.4.0" }, clock()),
      subjectDid: signingIdentity().did,
      issuerDid: signingIdentity().did,
      issuerRole: "agent",
      issuerKey: signingIdentity().keys.verification,
      now: clock(),
    });
  }
  /**
   * The registry's own card, as the routes serve it. On a replica it arrives inside the checkpoint:
   * the replica holds no key, and a card it minted would describe a different registry.
   */
  const cardFromView = (): string | undefined => replicaStore?.installedCheckpoint()?.payload.state.registry_card ?? primaryCard;
  const registryCardFor = (): string => {
    const registryCard = cardFromView();
    if (registryCard === undefined) {
      throw new PassportError("this replica has no checkpoint yet, so it has no registry card to publish");
    }
    return registryCard;
  };

  /**
   * The network's L3 for migrations: an append-only chain over the intents this registry has recorded, in
   * `<dir>/migration-ledger`, signed with the registry's own key.
   *
   * R-059's phase two says the intent is recorded on L3 before anything else happens. The reference ledger
   * is a file with a hash chain and a signed receipt; a deployment points the same interface at its
   * registry's own log. A replica holds no key and no ledger: intents are recorded by the primary.
   */
  let migrationLedgerCache: FileMigrationLedger | null = null;
  const migrationLedger = (): FileMigrationLedger => {
    if (migrationLedgerCache === null) {
      const identity = signingIdentity();
      migrationLedgerCache = FileMigrationLedger.open(
        join(options.dir, "migration-ledger"),
        {
          did: identity.did,
          keyId: `${identity.did}#${identity.keys.verification.keyId}`,
          privateKeyJwk: identity.keys.verification.privateKeyJwk as Record<string, unknown>,
        },
        registryCardFor(),
      );
    }
    return migrationLedgerCache;
  };

  // The list is re-signed when its contents change or when the copy in hand is older than
  // this. Re-signing on every request would make `iat` mean nothing — every answer would be
  // "issued just now", so a verifier's freshness policy could never tell a live answer from a
  // stale copy of one, which is the only thing such a policy is for.
  // One memory per server: the highest status-list serial seen from each issuer, so a list that
  // was published before a revocation cannot be replayed at this registry.
  const seenStatusListSerials = new Map<string, number>();
  // Whose list of attesting parties decides `accepted`. The operator's policy is the ceiling: a
  // caller may narrow it and never widen it. Before this the body's `accepted_attesters` replaced
  // the operator's list outright, so the party being verified could name its own voucher and turn
  // `accepted: false` into `accepted: true` with one field - the registry's policy was whatever the
  // last unauthenticated caller said it was (twelfth pass). The answer carries the set used and who
  // chose it, because a verdict that cannot say whose policy produced it is a verdict about nobody.
  const operatorAccepted: string[] = options.acceptedAttesters ?? [store.registryDid];
  const acceptedFor = (supplied: unknown): { set: string[]; source: string } => {
    const operatorSet = { set: operatorAccepted, source: "operator" };
    if (!Array.isArray(supplied) || !supplied.every((entry) => typeof entry === "string")) return operatorSet;
    const narrowed = (supplied as string[]).slice(0, 100).filter((did) => operatorAccepted.includes(did));
    return { set: narrowed, source: narrowed.length === (supplied as string[]).length ? "caller-narrowed" : "caller-narrowed-by-policy" };
  };

  // A contest is a fact about a DID that somebody tried to take it over. It is also a log entry an
  // unauthenticated caller can cause at will, and the log is the only equivocation detection the
  // system has: five hundred POSTs used to mean five hundred permanent entries, every later
  // `/registry/<did>` and `verifyOnline` scanned them, and past the monitor's own limit the
  // registry could no longer be monitored at all (ninth pass, finding 4).
  const contestWindowMs = (options.contestWindowSeconds ?? 3600) * 1000;
  const contestCap = options.maxContestEntries ?? 1000;
  const lastContestAt = new Map<string, number>();
  const contestsRecorded = (): number =>
    store.logEntries().filter((entry) => (entry as { type?: string }).type === "contest").length;
  /**
   * True when this refusal should be written to the log: once per DID per window, and never past
   * the cap. The caller is answered the same way either way - the record still reads contested,
   * because a contest is a claim anyone may file - so what changes is the log, not the answer.
   */
  const recordContest = (did: string, reason: string): boolean => {
    const now = clock().getTime();
    const last = lastContestAt.get(did);
    if (last !== undefined && now - last < contestWindowMs) {
      counters.contests.deduped += 1;
      return false;
    }
    if (contestsRecorded() >= contestCap) {
      counters.contests.suppressed += 1;
      return false;
    }
    lastContestAt.set(did, now);
    store.appendLog({
      type: "contest",
      registry: store.registryDid,
      did,
      at: clock().toISOString(),
      reason,
    });
    counters.contests.recorded += 1;
    return true;
  };

  const refreshMs = (options.statusListRefreshSeconds ?? 60) * 1000;
  type SignedStatusList = { credential: string; issuedAt: number; fingerprint: string; serial: number };
  let cachedList: SignedStatusList | null = null;
  // Serialize publication so an earlier snapshot cannot overwrite the cache after a later one.
  let listSigning: Promise<unknown> = Promise.resolve();
  let highestListSerial = 0;
  const withListSigning = <T>(body: () => Promise<T>): Promise<T> => {
    const signed = listSigning.then(body);
    listSigning = signed.catch(() => undefined);
    return signed;
  };

  // A suspended record's bit is set while the sanction holds: a suspension stops the agent acting, which
  // is what the bit says. The list carries one bit per DID and cannot say which of the three reasons set
  // it, so the registry serves the sanction beside it (see `/suspensions`) and a verifier that wants to
  // name the reason reads that.
  const revokedIndexes = (records: readonly RegistryRecord[]): number[] => records
    .filter((record) => record.revoked || record.deactivated || record.sanction?.suspended === true)
    .map((record) => record.status_list_index)
    .sort((a, b) => a - b);

  /** Sign only from the caller's already captured values. Call under withListSigning. */
  const statusListFor = async (size: number, revoked: number[], now: Date): Promise<SignedStatusList> => {
    const fingerprint = `${size}:${revoked.join(",")}`;
    if (cachedList && cachedList.fingerprint === fingerprint && now.getTime() - cachedList.issuedAt < refreshMs) {
      return cachedList;
    }
    let serial = store.bumpStatusListSerial();
    while (serial <= highestListSerial) serial = store.bumpStatusListSerial();
    const identity = signingIdentity();
    const credential = await issueStatusListCredential({
      issuerDid: identity.did,
      issuerKey: identity.keys.verification,
      id: listId(),
      size,
      revoked,
      serial,
      now,
    });
    highestListSerial = serial;
    const list = { credential, issuedAt: now.getTime(), fingerprint, serial };
    cachedList = list;
    wakeListWaiters();
    return list;
  };

  const statusListCredential = async (): Promise<string> => {
    if (replicaStore !== null) {
      const installed = replicaStore.installedCheckpoint();
      if (installed === null) {
        throw new PassportError("this replica has no checkpoint yet, so it has no status list to serve");
      }
      return installed.payload.state.status_list;
    }
    return withListSigning(async () => {
      const now = clock();
      return (await statusListFor(listBits(store.nextIndex()), revokedIndexes(store.all()), now)).credential;
    });
  };

  const suspensionRegisterCredential = async (): Promise<string> => {
    if (replicaStore !== null) {
      const installed = replicaStore.installedCheckpoint();
      if (installed === null) throw new PassportError("this replica has no checkpoint yet, so it has no register to serve");
      const register = installed.payload.state.suspension_register;
      if (register === undefined) {
        throw new PassportError("this replica's checkpoint predates the suspension register, so it cannot serve one");
      }
      return register;
    }
    return await issueSuspensionRegister({
      registryDid: store.registryDid,
      suspensions: store
        .all()
        .filter((record) => record.sanction?.suspended === true)
        .map((record) => ({
          did: record.did,
          since: record.sanction?.since ?? null,
          reason: record.sanction?.reason ?? null,
          authority: record.sanction?.authority ?? null,
        })),
      signer: { did: store.identity.did, key: store.identity.keys.verification },
      now: clock(),
    });
  };

  // The trust list is re-signed when it ages past the refresh window, and every signature
  // takes the next serial, so a verifier that remembers the last one it saw can tell a
  // rollback from a republication.
  /**
   * Callers waiting for the status list to move.
   *
   * A verifier that holds a list of serial N has no way to learn that the registry signed N+1 until
   * it asks again, and asking again on a timer is a poll with a latency nobody chose. These waiters
   * are woken when a list is signed and when a route changes what the list would say, so
   * `GET /statuslist?since=N&wait=25` answers the moment there is something new to answer with.
   */
  const listWaiters = new Set<() => void>();
  const wakeListWaiters = (): void => {
    for (const wake of [...listWaiters]) wake();
  };

  // --- who is calling ------------------------------------------------------
  const operatorDids = options.operatorDids ?? [];
  const guardDids = options.guardDids ?? [];
  const allowAdminToken = options.allowAdminToken ?? true;
  const requireSignedReservations = options.requireSignedReservations ?? true;
  const consumeNonce = (key: string, deadline: number, now: number, did?: string): boolean =>
    withRegistryDirectoryLock(store.dir, () => consumePersistedNonce(store.dir, key, deadline, now, did ?? ""));
  let warnedAboutAdminToken = false;

  /** A registered caller can use only the verification key its card names for this instant. */
  const keyForDid = (did: string, signedAt: Date, fragment: string): string | null => {
    const record = store.get(did);
    if (!record) return null;
    if (record.deactivated) throw new PassportError(`${did} is deactivated and cannot authorize requests`);
    try {
      const payload = decodeLayerCredential(record.c1_credential);
      if (payload.sub !== did || payload.iss !== did || payload.seshat?.layer !== "C1_core_identity") return null;
      const key = findKey(payload.layer as C1CoreIdentity, fragment, { at: signedAt });
      return key?.role === "verification" && Date.parse(key.active_from) <= signedAt.getTime() ? key.public_key_multibase : null;
    } catch {
      return null;
    }
  };

  /**
   * Whether the caller holds the key in its supplied C1.
   *
   * The body carries a self-signed C1 credential. Three things have to agree: the C1 is about
   * `did`, the C1's signature verifies under the key it names, and the request is signed by that same
   * key for that same DID label. This does not prove ownership of the DID. A reservation with no C1 and no signature is refused: an open write that
   * spends a bit of a bounded list is the shape of the review finding this closes.
   */
  const reservationBinding = async (
    request: IncomingMessage,
    url: URL,
    body: { did?: string; c1?: string } | null,
  ): Promise<{ ok: boolean; problems: string[] }> => {
    const did = body?.did;
    const c1 = body?.c1;
    if (typeof did !== "string") return { ok: false, problems: ["did is required"] };
    if (typeof c1 !== "string") {
      return { ok: false, problems: ["c1 is required: a reservation must carry the C1 that binds it to a key"] };
    }
    let key: string | null = null;
    let cardFragment: string | null = null;
    try {
      const payload = decodeLayerCredential(c1);
      if (payload.sub !== did) return { ok: false, problems: [`the C1 is about ${payload.sub}, not ${did}`] };
      if (payload.iss !== did) return { ok: false, problems: [`the C1 is issued by ${payload.iss}: a reservation needs the subject's own`] };
      if (payload.seshat?.layer !== "C1_core_identity") return { ok: false, problems: ["the credential is not a C1"] };
      const multibase = (payload.layer as C1CoreIdentity)?.cryptographic_keys?.verification_key?.public_key_multibase;
      if (typeof multibase !== "string") return { ok: false, problems: ["the C1 names no verification key"] };
      const verified = await compactVerify(c1, publicJwkFromMultibase(multibase), { algorithms: ["EdDSA"] });
      const cardKid = parseKeyId(verified.protectedHeader.kid ?? "");
      if (cardKid.did !== did || roleOfFragment(cardKid.fragment) !== "verification") {
        return { ok: false, problems: ["the reservation C1 must name this DID's verification key"] };
      }
      const labelProblem = reservationCardLabelProblem(payload.layer, did, cardKid.fragment);
      if (labelProblem !== null) return { ok: false, problems: [labelProblem] };
      key = multibase;
      cardFragment = cardKid.fragment;
    } catch (error) {
      return { ok: false, problems: [`the C1 does not verify: ${error instanceof Error ? error.message : "?"}`] };
    }
    const verdict = await verifyRequestSignature({
      authorization: request.headers.authorization,
      method: request.method ?? "POST",
      path: url.pathname,
      query: url.search.replace(/^\?/, ""),
      body,
      registry: store.registryDid,
      resolveKey: (signerDid, _at, fragment) => (signerDid === did && fragment === cardFragment ? key : null),
      consumeNonce,
      now: clock(),
    });
    if (!verdict.ok) return { ok: false, problems: verdict.problems };
    if (verdict.did !== did) return { ok: false, problems: [`${verdict.did} signed a reservation for ${did}`] };
    return { ok: true, problems: [] };
  };

  /**
   * The registry's PUP register, rebuilt from its own records.
   *
   * The register is a sorted tree over the commitments this registry has admitted, so it is derived from the
   * store rather than kept as a second copy of it: a register kept beside the records is a register that can
   * disagree with them.
   */
  const pupRegister = (): PupRegister => {
    const register = new PupRegister();
    for (const entry of store.pupCommitments()) register.add(entry.commitment, new Date(entry.added_at));
    for (const entry of store.pupNullifiers()) register.addNullifier(entry.value, new Date(entry.added_at));
    return register;
  };

  /**
   * A request signed with HTTP message signatures, RFC 9421.
   *
   * The signature covers the method, the path, the authority and, when there is a body, its digest,
   * so a proxy that rewrites the path or a body that was changed in flight fails the check. The
   * keyid is the same `did#fragment` the other scheme carries, so the key is resolved the same way,
   * and the authority table decides the same question for both: who is this, and may they do it.
   *
   * A state-changing request must carry a nonce. The created window alone is not replay protection:
   * inside it, the same signature verifies again, and the nonce is the only part of it that cannot
   * be produced twice.
   */
  const verifyRfc9421 = async (
    route: string,
    request: IncomingMessage,
    url: URL,
    targetDid: string | null,
  ): Promise<CallerVerdict> => {
    const raw = rawBodyOf(request);
    const headers: Record<string, string> = {};
    for (const [name, value] of Object.entries(request.headers)) {
      if (value === undefined) continue;
      headers[name.toLowerCase()] = Array.isArray(value) ? value.join(", ") : value;
    }
    const method = (request.method ?? "GET").toUpperCase();
    const message: HttpMessage = {
      method,
      url: `http://${headers.host ?? url.host}${url.pathname}${url.search}`,
      headers,
      body: raw !== null && raw.length > 0 ? raw : null,
    };
    const nowSeconds = Math.floor(clock().getTime() / 1000);
    const verdict = await verifyHttpRequest(message, {
      required: ["@method", "@path", "@authority"],
      maxAgeSeconds: REQUEST_MAX_AGE_SECONDS,
      now: nowSeconds,
      resolveKey: (keyid, created) => {
        try {
          const parsed = parseKeyId(keyid);
          if (!isDidSeshat(parsed.did) || roleOfFragment(parsed.fragment) !== "verification") return null;
          const multibase = keyForDid(parsed.did, new Date(created * 1000), parsed.fragment);
          return multibase === null ? null : (publicJwkFromMultibase(multibase) as unknown as Record<string, unknown>);
        } catch {
          return null;
        }
      },
    });
    const problems = [...verdict.errors];
    let callerDid: string | null = null;
    if (verdict.keyid !== null) {
      try {
        callerDid = parseKeyId(verdict.keyid).did;
      } catch {
        callerDid = null;
      }
    }
    if (problems.length > 0) return { ok: false, did: callerDid, via: "http-signature", problems };
    if (method !== "GET" && method !== "HEAD") {
      if (verdict.nonce === null || verdict.nonce === undefined) {
        return {
          ok: false,
          did: callerDid,
          via: "http-signature",
          problems: ["a state-changing request signed with RFC 9421 must carry a nonce parameter"],
        };
      }
      const claimed = consumeNonce(
        `http-signature:${verdict.keyid}:${verdict.nonce}`,
        (verdict.created ?? nowSeconds) + REQUEST_MAX_AGE_SECONDS,
        nowSeconds,
        callerDid ?? "",
      );
      if (!claimed) {
        return { ok: false, did: callerDid, via: "http-signature", problems: ["this nonce has already been used with this key"] };
      }
    }
    if (callerDid !== null && store.get(callerDid)?.deactivated) {
      return {
        ok: false,
        did: callerDid,
        via: "http-signature",
        problems: [`${callerDid} is deactivated and cannot authorize requests`],
      };
    }
    const authority = authorizeRequest({ route, callerDid, targetDid, operatorDids, guardDids });
    if (!authority.ok) return { ok: false, did: callerDid, via: "http-signature", problems: authority.problems };
    return { ok: true, did: callerDid, via: "http-signature", problems: [] };
  };

  const callerOf = async (
    route: string,
    request: IncomingMessage,
    url: URL,
    targetDid: string | null,
    body: unknown,
  ): Promise<CallerVerdict> => {
    if (request.headers["signature-input"] !== undefined || request.headers["signature"] !== undefined) {
      return await verifyRfc9421(route, request, url, targetDid);
    }
    if (signedRequestFrom(request.headers.authorization) !== null) {
      const verdict = await verifyRequestSignature({
        authorization: request.headers.authorization,
        method: request.method ?? "GET",
        path: url.pathname,
        query: url.search.replace(/^\?/, ""),
        body,
        registry: store.registryDid,
        resolveKey: keyForDid,
        consumeNonce,
        now: clock(),
      });
      if (!verdict.ok) return { ok: false, did: verdict.did, via: "signed", problems: verdict.problems };
      if (verdict.did !== null && store.get(verdict.did)?.deactivated) {
        return { ok: false, did: verdict.did, via: "signed", problems: [`${verdict.did} is deactivated and cannot authorize requests`] };
      }
      const authority = authorizeRequest({ route, callerDid: verdict.did, targetDid, operatorDids, guardDids });
      if (!authority.ok) return { ok: false, did: verdict.did, via: "signed", problems: authority.problems };
      return { ok: true, did: verdict.did, via: "signed", problems: [] };
    }
    if (allowAdminToken && isAdmin(store, request)) {
      if (!warnedAboutAdminToken) {
        warnedAboutAdminToken = true;
        process.stderr.write(
          "warning: the admin token was used to authorise a request. It says someone holds a string, not which DID acted; sign the request instead (docs/REGISTRY-CLIENT-AUTH-DESIGN.md).\n",
        );
      }
      // The token is coarse by definition: it authorises whatever the route does, for any DID, which
      // is exactly why it is on its way out. Holding it is the whole credential, so the authority
      // table does not apply to it - a table that could not tell one holder from another would only
      // pretend to be a rule.
      return { ok: true, did: null, via: "admin-token", problems: [] };
    }
    return { ok: false, did: null, via: "none", problems: ["no signed request and no admin token"] };
  };
  /** How long a caller may hold the connection open, in seconds. Bounded, so a request cannot pin a socket for ever. */
  const MAX_STATUS_LIST_WAIT_SECONDS = 30;

  let cachedTrustList: { credential: string; issuedAt: number; serial: number } | null = null;
  let trustListSigning: Promise<unknown> = Promise.resolve();
  let highestTrustListSerial = 0;
  const trustListCredential = async (): Promise<string> => {
    // The same two rules as the status list, for the same reason: a trust list's serial is what
    // lets a verifier tell a rollback from a republication, so it cannot go backwards either.
    const signed = trustListSigning.then(async () => {
    const now = clock();
    if (cachedTrustList && now.getTime() - cachedTrustList.issuedAt < refreshMs) {
      return cachedTrustList.credential;
    }
    let serial = store.bumpTrustListSerial();
    while (serial <= highestTrustListSerial) serial = store.bumpTrustListSerial();
    const credential = await issueTrustListCredential({
      issuerDid: signingIdentity().did,
      issuerKey: signingIdentity().keys.verification,
      id: trustListId(),
      serial,
      registries: trustedRegistries,
      now,
      ...(options.trustListValiditySeconds !== undefined
        ? { validForSeconds: options.trustListValiditySeconds }
        : {}),
    });
    highestTrustListSerial = serial;
    cachedTrustList = { credential, issuedAt: now.getTime(), serial };
    return credential;
    });
    trustListSigning = signed.catch(() => undefined);
    return await signed;
  };

  // The signed tree head over the registration log. Re-signed only when the log moves, so the
  // `iat` on a head says when that log became the log it is, not when someone asked.
  // One page of the log, and the default page. A caller that wants all of it walks it.
  const LOG_PAGE_MAX = 1000;
  const LOG_PAGE_DEFAULT = 200;
  let cachedHead: { treeSize: number; root: string; head: string } | null = null;
  /**
   * Leaf hashes, cached against the log length. The log is append-only, so a longer log extends
   * the list it had and the work per request is the new entries only. Without this every /log,
   * /log/head and /log/entry request canonicalized and hashed the whole log: one DID re-registering
   * itself 100 000 times made a 20-byte request occupy the event loop for a second
   * (SECURITY-REVIEW-PRIVACY-DOS 3).
   */
  let leafCache: { treeSize: number; leafHashes: string[] } | null = null;
  /**
   * Work the log reader has actually done, counted rather than timed.
   *
   * A test that asserts "answering the head costs the new entries only" has to see the work, not
   * the machine's clock: under a parallel test suite a wall-clock figure measures the scheduler,
   * and it went red on a good build twice for that reason. Counted work is the property itself.
   */
  const logWork = { leafHashesComputed: 0, merkleRootsComputed: 0 };
  const leafHashesFor = (entries: { type: string; did: string; at: string }[]): string[] => {
    if (leafCache && leafCache.treeSize <= entries.length) {
      const next = leafCache.leafHashes.slice();
      for (let index = leafCache.treeSize; index < entries.length; index += 1) {
        next.push(leafHash(entries[index] as Parameters<typeof leafHash>[0]));
      }
      logWork.leafHashesComputed += entries.length - leafCache.treeSize;
      leafCache = { treeSize: entries.length, leafHashes: next };
      return next;
    }
    const leafHashes = entries.map((entry) => leafHash(entry as Parameters<typeof leafHash>[0]));
    logWork.leafHashesComputed += leafHashes.length;
    leafCache = { treeSize: entries.length, leafHashes };
    return leafHashes;
  };
  const treeHead = async (): Promise<{ treeSize: number; root: string; head: string; leafHashes: string[] }> => {
    if (replicaStore !== null) {
      const installed = replicaStore.installedCheckpoint();
      if (installed === null) {
        throw new PassportError("this replica has no checkpoint yet, so it has no log to describe");
      }
      // The head the primary signed, not a new one: a replica cannot sign, and a head it made up
      // would be a statement about a log nobody attested to.
      return {
        treeSize: installed.payload.tree_size,
        root: installed.payload.root,
        head: installed.payload.tree_head,
        leafHashes: leafHashesFor(store.logEntries()),
      };
    }
    const entries = store.logEntries();
    const leafHashes = leafHashesFor(entries);
    logWork.merkleRootsComputed += 1;
    const root = merkleRoot(leafHashes);
    if (cachedHead && cachedHead.treeSize === entries.length && cachedHead.root === root) {
      return { ...cachedHead, leafHashes };
    }
    const head = await signTreeHead({
      registryDid: signingIdentity().did,
      key: signingIdentity().keys.verification,
      treeSize: entries.length,
      root,
      now: clock(),
    });
    cachedHead = { treeSize: entries.length, root, head };
    return { treeSize: entries.length, root, head, leafHashes };
  };

  const replicationToken = options.replication?.token ?? null;

  /** Capture one detached store snapshot, then sign it without holding a database lock. */
  const checkpointForReplication = async (): Promise<{ checkpoint: string; epoch: number; revision: number }> => {
    const { snapshot, now, counters, list } = await withListSigning(async () => {
      const snapshot = store.captureCheckpointState();
      const now = clock();
      const counters = bumpReplicationRevision(options.dir);
      const list = await statusListFor(listBits(snapshot.next_index), revokedIndexes(snapshot.records), now);
      return { snapshot, now, counters, list };
    });
    const identity = signingIdentity();
    const head = await signTreeHead({
      registryDid: identity.did,
      key: identity.keys.verification,
      treeSize: snapshot.log.length,
      root: merkleRoot(snapshot.log.map((entry) => leafHash(entry))),
      now,
    });
    const checkpoint = await createRegistryCheckpoint({
      identity,
      counters,
      state: {
        ...snapshot,
        registry_card: registryCardFor(),
        status_list_serial: list.serial,
        status_list: list.credential,
        // The register travels with the checkpoint, so a replica answers the same question the primary
        // does rather than telling a verifier it cannot say why (R-099, §12.59).
        suspension_register: await suspensionRegisterCredential(),
      },
      treeHead: head,
      now,
    });
    return { checkpoint, epoch: counters.epoch, revision: counters.revision };
  };

  const fetcher: StatusListFetcher = {
    name: "registry",
    async fetch(id: string) {
      return id === listId() ? await statusListCredential() : null;
    },
  };

  /**
   * Counters a person can read and a scraper can parse. Deliberately small and monotonic: what
   * this process has answered since it started, by route and by status class, plus what the store
   * holds. They are per process, so a restart resets them - a counter that survived a restart
   * would have to be a record, and a record would be a second source of truth about the store.
   */
  const counters = {
    started_at: new Date().toISOString(),
    requests: 0,
    in_flight: 0,
    verifications_in_flight: 0,
    by_status: { "2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0 } as Record<string, number>,
    by_route: {} as Record<string, number>,
    rate_limited: 0,
    /**
     * Contests the log took, and contests it did not. An unauthenticated caller can file a contest
     * against any registered DID, so the log cannot take one per request: it takes one per DID per
     * window, and stops at a cap. Both numbers are published here because a cap an operator cannot
     * see is a cliff (ninth pass, finding 4).
     */
    contests: { recorded: 0, deduped: 0, suppressed: 0 },
  };
  /** `/register`, not `/registry/<did>`: a counter keyed by an id is a counter nobody can read. */
  const routeKey = (path: string): string => {
    if (path.startsWith("/registry/")) return "/registry/<did>";
    if (path.startsWith("/card/")) return "/card/<did>";
    if (path.startsWith("/did/seshat/")) return "/did/seshat/<id>";
    if (path.startsWith("/log/entry/")) return "/log/entry/<i>";
    if (path.startsWith("/vouches/")) return "/vouches/<did>";
    if (path.startsWith("/ui/agent/")) return "/ui/agent/<did>";
    return path;
  };

  let listenersReady = false;
  const adminLimiter = limiter === null || adminPort === undefined ? null : new RateLimiter({
    ...(options.rateLimit || DEFAULT_RATE_LIMIT),
    trustedProxies: [],
  });
  const handler = (request: IncomingMessage, response: ServerResponse, admin: boolean): void => {
    // The request id is taken from the caller when it sent one, so a proxy's id and this
    // registry's records line up; otherwise it is minted here and returned in the response.
    const supplied = request.headers["x-request-id"];
    const requestId = typeof supplied === "string" && supplied.length > 0 && supplied.length <= 200 ? supplied : randomUUID();
    const startedAt = Date.now();
    counters.requests += 1;
    counters.in_flight += 1;
    // A verification holds a slot for as long as it runs, and `finish` gives it back exactly once - including when the
    // caller's socket dies before a verdict is written, which is why the slot is released here rather than in the
    // route. The take itself happens in the route, before anything there awaits. (SECURITY: F8)
    let holdsVerificationSlot = false;
    let logged = false;
    const finish = (): void => {
      if (logged) return;
      logged = true;
      counters.in_flight -= 1;
      if (holdsVerificationSlot) {
        holdsVerificationSlot = false;
        counters.verifications_in_flight -= 1;
      }
      const status = response.statusCode;
      const bucket = `${Math.floor(status / 100)}xx`;
      counters.by_status[bucket] = (counters.by_status[bucket] ?? 0) + 1;
      const route = routeKey((request.url ?? "/").split("?")[0] as string);
      counters.by_route[route] = (counters.by_route[route] ?? 0) + 1;
      if (status === 429) counters.rate_limited += 1;
      (options.logger ?? defaultRegistryLogger)({
        ts: new Date().toISOString(),
        level: status >= 500 ? "error" : status >= 400 ? "warn" : "info",
        msg: "request",
        request_id: requestId,
        method: request.method ?? "GET",
        route,
        status,
        duration_ms: Date.now() - startedAt,
        registry_did: store.registryDid,
        ...(typeof request.socket?.remoteAddress === "string" ? { remote: request.socket.remoteAddress } : {}),
      });
    };
    response.once("finish", finish);
    response.once("close", finish);
    response.setHeader("x-request-id", requestId);
    const respond = async () => {
      try {
        const registryCard = cardFromView();
        // One context for every caller that registers a passport: the registration route, and a migration's
        // admission, which registers through the same checks rather than a second copy of them.
        const registrationContext: RegistrationContext = {
          store,
          registryCard,
          listId,
          clock,
          publicBaseUrl,
          fetcher,
          trustedRegistries,
          recordContest,
          log: options.logger ?? defaultRegistryLogger,
          ...(options.pupProofVerifier === undefined ? {} : { verifyPupProof: options.pupProofVerifier }),
        };
        const url = new URL(request.url ?? "/", publicBaseUrl || "http://localhost");
        const path = url.pathname;
        const method = request.method ?? "GET";
        // A replica labels every answer with the checkpoint it is serving, so a caller can see which
        // state it read and how far behind it may be. Silence about the state is the thing a reader
        // of a replica cannot afford.
        if (replicaStore !== null) {
          const installed = replicaStore.installedCheckpoint();
          if (installed !== null) {
            response.setHeader("x-registry-epoch", String(installed.payload.epoch));
            response.setHeader("x-registry-revision", String(installed.payload.revision));
            response.setHeader("x-log-tree-size", String(installed.payload.tree_size));
            response.setHeader("x-log-root", installed.payload.root);
            response.setHeader("x-checkpoint-iat", String(installed.payload.iat));
          }
        }
        // The accepting socket, not a request header, determines which routes it can serve.
        if ((admin && (method !== "POST" || !ADMIN_PATHS.has(path))) ||
            (!admin && adminPort !== undefined && ADMIN_PATHS.has(path))) {
          return json(response, { status: 404, body: { error: "route not found on this listener" } });
        }
        if (admin && !listenersReady) {
          return json(response, { status: 503, body: { error: "registry is starting" } });
        }
        // A replica writes nothing. `/verify` is a POST that computes a verdict and stores nothing, so
        // it stays; everything else that would mutate is refused by name rather than by a store that
        // happens to throw.
        if (
          replicaStore !== null &&
          method !== "GET" &&
          method !== "HEAD" &&
          path !== "/verify" &&
          path !== "/ui/verify"
        ) {
          return json(response, {
            status: 403,
            body: {
              error: "readOnly",
              reason: "this registry is a read-only replica: writes belong to the primary it replicates",
              path,
            },
          });
        }
        // Forwarded headers say nothing about the transport this connection used. An off-host
        // proxy must connect over TLS too; a local proxy may use loopback as its internal hop.
        const tls = (request.socket as { encrypted?: boolean }).encrypted === true;
        const transportProtected = credentialTransportAllowed({
          tls,
          localAddress: request.socket?.localAddress,
          remoteAddress: request.socket?.remoteAddress,
          forwardedProto: request.headers["x-forwarded-proto"],
          trustedProxies: options.trustedProxies ?? (options.rateLimit === false ? [] : options.rateLimit?.trustedProxies) ?? [],
        });
        if (!transportProtected && hasCredentialHeaders(request.headers)) {
          return json(response, { status: 403, body: { error: "credentialed requests require HTTPS except on literal loopback" } });
        }
        // `--require-https` was parsed, validated and passed along, and then never consulted: a
        // registry started with it served plain HTTP and the admin token travelled in cleartext
        // while three documents promised otherwise (SECURITY-REVIEW-OPS 2). The probes stay open so
        // a container healthcheck works without a certificate; nothing else does.
        if (options.requireHttps) {
          const forwarded = request.headers["x-forwarded-proto"];
          const viaProxy = !admin && typeof forwarded === "string" && forwarded.split(",")[0]?.trim() === "https";
          if (!tls && !viaProxy && path !== "/health" && path !== "/ready") {
            json(response, {
              status: 403,
              body: {
                error:
                  "this registry requires HTTPS: the request arrived over plain HTTP, so a token or a credential would travel in cleartext",
              },
            });
            return;
          }
        }
        const requestLimiter = admin ? adminLimiter : limiter;
        if (requestLimiter) {
          // Wall-clock time, not the registry's data clock: this is about how fast someone is
          // knocking, and a frozen clock would freeze the window with it.
          const client = requestLimiter.keyFor(request.socket?.remoteAddress, request.headers["x-forwarded-for"]);
          const wallClock =
            options.rateLimit !== false && options.rateLimit?.nowMs ? options.rateLimit.nowMs() : Date.now();
          const wait = requestLimiter.check(client, wallClock);
          if (wait !== null) {
            const limit = (options.rateLimit === false ? DEFAULT_RATE_LIMIT : options.rateLimit ?? DEFAULT_RATE_LIMIT).max;
            response.writeHead(429, {
              "content-type": "application/json; charset=utf-8",
              "retry-after": String(wait),
              "cache-control": "no-store",
            });
            response.end(JSON.stringify({ error: "too many requests", retry_after_seconds: wait, limit }, null, 2));
            return;
          }
        }
        // `/health` says the process is alive; `/ready` says it can take work. They are different
        // questions, and a load balancer needs the second one: during a drain the process is
        // healthy and must stop receiving traffic.
        if ((method === "GET" || method === "HEAD") && path === "/ready") {
          if (draining) {
            return json(response, {
              status: 503,
              body: {
                ready: false,
                reason: "draining: this registry is finishing in-flight requests and taking no new ones",
              },
            });
          }
          if (replicaStore !== null && replicaConfig !== undefined) {
            const verdict = replicaStore.readiness({
              // Wall clock, like the rate limiter: a readiness deadline is about elapsed real time,
              // and the registry's data clock can be frozen in a test.
              now: Date.now(),
              maxStaleSeconds: replicaConfig.maxStaleSeconds ?? 60,
              maxLagSeconds: replicaConfig.maxLagSeconds ?? 120,
            });
            return json(response, {
              status: verdict.ready ? 200 : 503,
              body: {
                ready: verdict.ready,
                ...(verdict.reason !== undefined ? { reason: verdict.reason } : {}),
                registry_did: store.registryDid,
                replica_of: replicaConfig.primaryUrl,
                serving: verdict.served,
                last_contact_seconds_ago: verdict.last_contact_seconds_ago,
                last_refusal: verdict.last_refusal,
              },
            });
          }
          try {
            store.all();
            return json(response, {
              status: 200,
              body: { ready: true, store: "readable", registry_did: store.registryDid },
            });
          } catch (error) {
            return json(response, {
              status: 503,
              body: { ready: false, reason: `the store cannot be read: ${error instanceof Error ? error.message : "?"}` },
            });
          }
        }

        // HEAD is GET without a body, per HTTP: a probe should not get a 404.
        if (method === "HEAD" && path === "/health") {
          response.writeHead(200, { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" });
          return response.end();
        }

        // Counters, for a person and for a scraper: JSON, and the same numbers as Prometheus text
        // when the caller asks for it. Per process, and monotonic until the process restarts.
        if (method === "GET" && path === "/metrics") {
          // Counters name the registry, how big its store is and how much traffic it takes: reconnaissance for
          // whoever is choosing a target, and nothing an anonymous reader needs. The operator reads them with the
          // admin token, or with the metrics token where the registry has no admin token to offer - a read-only
          // replica. Neither token appears in the response. (SECURITY: F3)
          const metricsToken = options.metricsToken;
          const presented = adminTokenFrom(request);
          const byAdmin = (() => {
            try {
              return isAdmin(store, request);
            } catch {
              // A replica has no admin token to compare against; that is not an error here, it is the reason the
              // metrics token exists.
              return false;
            }
          })();
          const byMetricsToken =
            typeof metricsToken === "string" && metricsToken.length > 0 && presented !== null && tokenMatches(presented, metricsToken);
          if (!byAdmin && !byMetricsToken) {
            return json(response, { status: 401, body: { error: "metrics require the admin token, or the metrics token where one is set" } });
          }
          const records = store.all();
          const body = {
            ...counters,
            uptime_seconds: Math.round((Date.now() - new Date(counters.started_at).getTime()) / 1000),
            registry_did: store.registryDid,
            store: {
              records: records.length,
              agents: records.filter((record) => record.kind === "agent").length,
              issuers: records.filter((record) => record.kind === "issuer").length,
              revoked: records.filter((record) => record.revoked).length,
              deactivated: records.filter((record) => record.deactivated).length,
              log_entries: store.logEntries().length,
            },
          };
          if (String(request.headers.accept ?? "").includes("text/plain")) {
            const lines: string[] = [];
            for (const [key, value] of Object.entries(counters.by_status)) lines.push(`seshat_requests_status{status="${key}"} ${value}`);
            for (const [key, value] of Object.entries(counters.by_route)) lines.push(`seshat_requests_route{route="${key}"} ${value}`);
            lines.push(`seshat_requests_total ${counters.requests}`);
            lines.push(`seshat_requests_in_flight ${counters.in_flight}`);
            lines.push(`seshat_verifications_in_flight ${counters.verifications_in_flight}`);
            lines.push(`seshat_rate_limited_total ${counters.rate_limited}`);
            lines.push(`seshat_store_records ${records.length}`);
            lines.push(`seshat_store_revoked ${body.store.revoked}`);
            lines.push(`seshat_log_entries ${body.store.log_entries}`);
            response.writeHead(200, { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" });
            return response.end(`${lines.join("\n")}\n`);
          }
          return json(response, { status: 200, body });
        }

        if (method === "GET" && path === "/health") {
          return json(response, {
            status: 200,
            body: {
              ok: true,
              registry_did: store.registryDid,
              list_id: listId(),
              trust_list: trustListId(),
              agents: store.all().filter((record) => record.kind === "agent").length,
              issuers: store.all().filter((record) => record.kind === "issuer").length,
              revoked: store.all().filter((record) => record.revoked).length,
              deactivated: store.all().filter((record) => record.deactivated).length,
            },
          });
        }

        // DID resolution, HTTPS well-known profile (docs/DID-METHOD-SESHAT.md §5.2).
        //
        // The document is served as the subject signed it, never rewritten: a deactivation
        // recorded here belongs to the registry, and injecting it into a signed document
        // would break its proof. A caller that asks for a resolution result gets the
        // standard shape instead, with `didDocumentMetadata.deactivated` beside it.
        // The registry's own statement about a DID: the key it accepted and the status bit it assigned, signed with
        // the registry's key. A DID document is signed by the subject, so it proves the subject said something; this
        // is the registry saying it, which is what a verifier that was told to read this registry can check.
        // (SECURITY: F1, F5)
        if (method === "GET" && path.startsWith("/did/seshat/") && path.endsWith("/binding")) {
          const id = path.slice("/did/seshat/".length, -"/binding".length);
          const did = `did:seshat:${id}`;
          const record = store.get(did);
          if (!record) return json(response, { status: 404, body: { error: "notFound", did } });
          // The registry's own clock, the same one the rest of the route reads: a binding dated by a second clock is
          // a binding a verifier that started its run a moment ago reads as issued in its future.
          const compact = await bindingForRecord(store, did, listId(), clock());
          const claims = JSON.parse(Buffer.from(String(compact).split(".")[1] as string, "base64url").toString("utf8")) as unknown;
          return json(response, {
            status: 200,
            body: { did, binding: compact, claims },
          });
        }

        if (method === "GET" && path.startsWith("/did/seshat/")) {
          const id = path.slice("/did/seshat/".length);
          const record = store.get(`did:seshat:${id}`);
          if (!record) return json(response, { status: 404, body: { error: "notFound", did: `did:seshat:${id}` } });
          const wantsResolution = (request.headers.accept ?? "").includes("application/did-resolution+json");
          if (wantsResolution) {
            return json(response, {
              status: 200,
              body: {
                didResolutionMetadata: { contentType: "application/did+json" },
                didDocument: record.did_document,
                didDocumentMetadata: {
                  ...(record.did_document.proof?.created ? { created: record.did_document.proof.created } : {}),
                  updated: record.registered_at,
                  ...(record.deactivated ? { deactivated: true } : {}),
                },
              },
            });
          }
          return json(response, { status: 200, body: record.did_document });
        }

        // The list is served as the credential itself, not as a JSON string containing one:
        // a fetcher has to be able to read the bytes and verify them, and a quoted JWT is
        // not a JWS.
        if (method === "GET" && path === "/statuslist") {
          // `since` turns a poll into a wait: a caller that already holds serial N asks for the
          // next one, and the registry holds the request until it has something to say or the wait
          // runs out. 304 says "nothing newer than what you hold", which is the answer a cache
          // needs; 200 carries the list and its serial in a header.
          const sinceRaw = url.searchParams.get("since");
          const waitRaw = url.searchParams.get("wait");
          const since = sinceRaw === null ? null : Number(sinceRaw);
          if (since !== null && (!Number.isInteger(since) || since < 0)) {
            return json(response, { status: 400, body: { error: "since must be a non-negative integer serial" } });
          }
          const wait = waitRaw === null ? 0 : Number(waitRaw);
          if (!Number.isInteger(wait) || wait < 0 || wait > MAX_STATUS_LIST_WAIT_SECONDS) {
            return json(response, {
              status: 400,
              body: { error: `wait must be a whole number of seconds between 0 and ${MAX_STATUS_LIST_WAIT_SECONDS}` },
            });
          }

          const replicaHead = replicaStore?.installedCheckpoint() ?? null;
          if (replicaStore !== null && replicaHead === null) {
            return json(response, {
              status: 503,
              body: { error: "this replica has no checkpoint yet, so it has no status list to serve" },
            });
          }
          let credential = await statusListCredential();
          if (replicaStore === null && since !== null && wait > 0 && (cachedList?.serial ?? 0) <= since) {
            await new Promise<void>((resolve) => {
              const wake = (): void => {
                clearTimeout(timer);
                listWaiters.delete(wake);
                resolve();
              };
              const timer = setTimeout(() => {
                listWaiters.delete(wake);
                resolve();
              }, wait * 1000);
              listWaiters.add(wake);
            });
            credential = await statusListCredential();
          }
          const serial = replicaHead !== null ? replicaHead.payload.state.status_list_serial : (cachedList?.serial ?? null);
          if (since !== null && serial !== null && serial <= since) {
            response.writeHead(304, { "cache-control": "no-store", ...(serial === null ? {} : { "x-status-list-serial": String(serial) }) });
            return response.end();
          }
          response.writeHead(200, {
            "content-type": "application/vc+jwt; charset=utf-8",
            "cache-control": "no-store",
            ...(serial === null ? {} : { "x-status-list-serial": String(serial) }),
          });
          return response.end(credential);
        }

        // This registry's trust list: the registries whose registrations it accepts, signed by
        // the key its card publishes. Served as the JWS itself, like the status list, because a
        // fetcher has to verify the bytes and a quoted JWT is not a JWS.
        if (method === "GET" && path === "/trustlist") {
          if (replicaStore !== null) {
            return json(response, {
              status: 503,
              body: {
                error:
                  "a read-only replica cannot publish a trust list: a trust list is a signed statement by the registry, and this process holds no key of its own",
              },
            });
          }
          response.writeHead(200, {
            "content-type": "application/vc+jwt; charset=utf-8",
            "cache-control": "no-store",
          });
          return response.end(await trustListCredential());
        }

        // The registration log, its signed head, and one entry with the audit path that puts it
        // in the tree the head covers. This is what a monitor reads and what an equivocation
        // proof is made of.
        if (method === "GET" && path === "/log") {
          // Paged, because the log is append-only and a whole-log answer is a bandwidth amplifier:
          // 100 000 entries is a 60 MiB body for a 20-byte request, and the monitor reads it all
          // into memory (SECURITY-REVIEW-PRIVACY-DOS 3). `?from=<i>&count=<n>` walks it.
          if (replicaStore !== null && replicaStore.installedCheckpoint() === null) {
            return json(response, {
              status: 503,
              body: { error: "this replica has no checkpoint yet, so there is no log to serve", ready: false },
            });
          }
          const from = Math.max(0, Number(url.searchParams.get("from") ?? 0) || 0);
          const count = Math.min(
            LOG_PAGE_MAX,
            Math.max(1, Number(url.searchParams.get("count") ?? LOG_PAGE_DEFAULT) || LOG_PAGE_DEFAULT),
          );
          const entries = store.logEntries();
          const { treeSize, root, head, leafHashes } = await treeHead();
          const page = entries.slice(from, from + count);
          return json(response, {
            status: 200,
            body: {
              registry_did: store.registryDid,
              tree_size: treeSize,
              root,
              head,
              from,
              count: page.length,
              more: from + page.length < treeSize,
              entries: page.map((entry, offset) => ({ index: from + offset, entry, leaf: leafHashes[from + offset] })),
            },
          });
        }

        if (method === "GET" && path === "/log/head") {
          if (replicaStore !== null && replicaStore.installedCheckpoint() === null) {
            return json(response, {
              status: 503,
              body: { error: "this replica has no checkpoint yet, so there is no log to serve", ready: false },
            });
          }
          const { treeSize, root, head } = await treeHead();
          return json(response, {
            status: 200,
            body: { registry_did: store.registryDid, tree_size: treeSize, root, head },
          });
        }

        if (method === "GET" && path.startsWith("/log/entry/")) {
          if (replicaStore !== null && replicaStore.installedCheckpoint() === null) {
            return json(response, {
              status: 503,
              body: { error: "this replica has no checkpoint yet, so there is no log to serve", ready: false },
            });
          }
          const raw = path.slice("/log/entry/".length);
          if (!/^[0-9]+$/.test(raw)) {
            return json(response, {
              status: 400,
              body: { error: "a log entry is addressed by its decimal index", index: raw },
            });
          }
          const index = Number(raw);
          const entries = store.logEntries();
          if (!Number.isInteger(index) || index < 0 || index >= entries.length) {
            return json(response, { status: 404, body: { error: "no such log entry", index } });
          }
          const { treeSize, root, head, leafHashes } = await treeHead();
          return json(response, {
            status: 200,
            body: {
              registry_did: store.registryDid,
              index,
              entry: entries[index],
              leaf: leafHashes[index],
              tree_size: treeSize,
              root,
              head,
              audit_path: auditPath(index, leafHashes),
            },
          });
        }

        // What a replica fetches. One complete signed checkpoint per request: the records, the
        // high-water mark, the exact signed status list, the log and a signed tree head over it. A
        // registry that sets no replication token has no such route, and the answer to a caller
        // without the token is the same 401 whatever it asked for.
        if (method === "GET" && path === "/replication/checkpoint") {
          if (replicationToken === null || replicaStore !== null) {
            return json(response, { status: 404, body: { error: "route not found on this listener" } });
          }
          if (!tokenMatches(adminTokenFrom(request), replicationToken)) {
            return json(response, {
              status: 401,
              body: { error: "a checkpoint needs the replication token in Authorization: Bearer <token>" },
            });
          }
          const issued = await checkpointForReplication();
          response.writeHead(200, {
            "content-type": "application/vc+jwt; charset=utf-8",
            "cache-control": "no-store",
            "x-registry-epoch": String(issued.epoch),
            "x-registry-revision": String(issued.revision),
          });
          return response.end(issued.checkpoint);
        }

        // A passport must declare its status entry when it is issued, and the bit is assigned
        // here, so the slot has to be reservable before there is a passport to register.
        if (method === "POST" && path === "/status/reserve") {
          const body = (await readBody(request)) as { did?: string; c1?: string } | null;
          const did = body?.did;
          if (typeof did !== "string" || !isDidSeshat(did)) {
            return json(response, { status: 400, body: { error: "did must be a did:seshat identifier" } });
          }
          // By default the caller proves possession of the key named in its supplied C1.
          // Matching DID labels do not establish ownership of an unregistered DID.
          const binding = requireSignedReservations
            ? await reservationBinding(request, url, body)
            : { ok: true, problems: [] };
          if (!binding.ok) {
            return json(response, {
              status: 401,
              body: {
                error:
                  "a reservation must be signed by the key its C1 names, and the self-signed C1 must name the requested DID",
                problems: binding.problems,
              },
            });
          }
          const record = store.get(did);
          if (record?.deactivated) {
            return json(response, {
              status: 409,
              body: { error: `${did} is deactivated: deactivation is final, so it cannot reserve a bit again` },
            });
          }
          // The list is a fixed 131072 bits, so reservations are bounded by it: an unbounded
          // counter would eventually hand out an index the list cannot hold, and the list would
          // then fail to publish for every verifier at once (SECURITY-REVIEW §6). A full registry
          // says so, cleanly, instead.
          const already = store.reservedIndex(did);
          if (already === null && store.reservedCount() >= maxLive) {
            // Before saying "full", drop the reservations nobody came back for. This is the only
            // place it runs, because it is the only place it can matter.
            const ttl = options.reservationTtlSeconds ?? 900;
            const released = store.releaseStaleReservations(new Date(clock().getTime() - ttl * 1000));
            if (released > 0) {
              // Re-check with the freed bits.
              if (store.reservedCount() < maxLive) {
                const index = store.reserve(did, clock());
                return json(response, {
                  status: 200,
                  body: {
                    did,
                    registry_did: store.registryDid,
                    status_list_index: index,
                    status_entry: statusEntry(listId(), index),
                    status_list: listId(),
                    released_stale: released,
                  },
                });
              }
            }
          }
          if (already === null && store.reservedCount() >= maxLive) {
            return json(response, {
              status: 507,
              body: {
                error: `this registry holds ${store.reservedCount()} live records, which is its limit (--max-registrations ${maxLive}): retire or let a reservation expire, or raise the limit. The status list itself grows in blocks of ${listBlock} bits, so this limit is about how many DIDs the operator promised to serve, not about bits`,
                capacity: maxLive,
              },
            });
          }
          const index = store.reserve(did, clock());
          return json(response, {
            status: 200,
            body: {
              did,
              registry_did: store.registryDid,
              status_list_index: index,
              status_entry: statusEntry(listId(), index),
              status_list: listId(),
            },
          });
        }

        // An operator clearing a reservation that never became a record. Without this, a bit taken
        // by someone who never came back waits for the TTL.
        if (method === "POST" && path === "/status/release") {
          const body = (await readBody(request)) as { did?: unknown } | null;
          if (typeof body?.did !== "string") return json(response, { status: 400, body: { error: "did is required" } });
          const caller = await callerOf("POST /status/release", request, url, body.did, body);
          if (!caller.ok) {
            return json(response, { status: 401, body: { error: "releasing a reservation is the subject's or the operator's", problems: caller.problems } });
          }
          const released = store.releaseReservation(body.did);
          return json(response, { status: released ? 200 : 404, body: { released, did: body.did } });
        }

        // The registry's own C1 credential. A status list is signed by whoever maintains it,
        // so a verifier that has the list and not this card cannot check the signature and
        // must fail closed. Publishing the card is what makes the list checkable offline.
        // The card of any DID this registry holds a record for. `/registry/<did>` deliberately
        // serves the record without it; this is the route that makes the documented online route to
        // role-attested work, because a verifier that reaches the home can then hold the issuer's
        // card instead of taking the passport's word for it (SECURITY-REVIEW-DOCS 17). A card is
        // public material: it is the same credential the agent ships in its own passports.
        if (method === "GET" && path.startsWith("/card/")) {
          let did: string;
          try {
            did = decodeURIComponent(path.slice("/card/".length));
          } catch {
            return json(response, { status: 400, body: { error: "the DID in the path is not valid percent-encoding" } });
          }
          const record = store.get(did);
          if (!record) return json(response, { status: 404, body: { error: "notFound", did } });
          // What this registry accepted the DID as, signed with its own key. A card alone proves a key;
          // the role a layer credential names is the signer's claim about itself until the registry that
          // holds the DID says otherwise, and this is where it says it.
          const attestation = await issueRegistryAttestation({
            registryDid: store.registryDid,
            registryKey: store.identity.keys.verification,
            did,
            kind: record.kind,
            issuerRole: record.issuer_role,
          });
          return json(response, {
            status: 200,
            body: { did, c1_credential: record.c1_credential, attestation },
          });
        }

        // --- the PUP register (R-063) -------------------------------------------------------------------
        // Two read routes and no write route: a commitment is added by a registration that proved it absent,
        // which is the one path that has something to add.
        if (method === "GET" && path === "/pup/root") {
          // A store written before the register existed has no register to publish. Reporting the empty tree for it
          // would tell a client that every source is absent, which is the one answer this route must never give
          // from a store it cannot read (aggressive review of cfe9e7a, 5).
          if (!store.pupStatePresent()) {
            return json(response, {
              status: 409,
              body: {
                error: "this registry's store predates the PUP register, so it has none to publish",
                pup_state: "absent",
                detail: NO_REGISTER_ROUTE,
              },
            });
          }
          const register = pupRegister();
          return json(response, { status: 200, body: { root: register.root(), size: register.size(), leaf_version: register.leafVersion() } });
        }
        if (method === "GET" && path === "/pup/proof") {
          const commitment = url.searchParams.get("commitment") ?? "";
          if (!/^[0-9a-f]{64}$/.test(commitment)) {
            return json(response, {
              status: 400,
              body: { error: "commitment is a 32-byte field element in lowercase hex", got: commitment },
            });
          }
          if (!store.pupStatePresent()) {
            return json(response, {
              status: 409,
              body: {
                error: "this registry's store predates the PUP register, so it has none to prove against",
                pup_state: "absent",
                detail: NO_REGISTER_ROUTE,
              },
            });
          }
          const register = pupRegister();
          if (register.has(commitment)) {
            return json(response, {
              status: 409,
              body: {
                error: `${commitment} is in this register, so there is no absence to prove`,
                root: register.root(),
                size: register.size(),
              },
            });
          }
          return json(response, { status: 200, body: register.absenceProof(commitment) });
        }

        if (method === "GET" && path === "/card") {
          if (registryCard === undefined) {
            return json(response, {
              status: 503,
              body: { error: "this replica has no checkpoint yet, so it has no registry card to publish" },
            });
          }
          return json(response, {
            status: 200,
            body: { did: store.registryDid, c1_credential: registryCard, status_list: listId() },
          });
        }

        if (method === "GET" && path.startsWith("/registry/")) {
          let did: string;
          try {
            did = decodeURIComponent(path.slice("/registry/".length));
          } catch {
            return json(response, {
              status: 400,
              body: { error: "the DID in the path is not valid percent-encoding" },
            });
          }
          const record = store.get(did);
          if (!record) return json(response, { status: 404, body: { error: "notFound", did } });
          return json(response, {
            status: 200,
            body: {
              ...record,
              did_document: record.did_document.id,
              // The document itself is served by the DID's resolver, not here, so the hash the
              // possession proof commits to travels with the record: a verifier checking whether
              // the DID authorised this registration has to be able to see which document it was.
              did_document_hash: didDocumentHash(record.did_document),
              c1_credential: undefined,
              // A contest is somebody else's claim on this DID that was refused. It stays in the
              // log, and a verifier that reads the record is told the record is disputed.
              contested: store.logEntries().some((entry) => entry.type === "contest" && entry.did === did),
            },
          });
        }

        if (method === "GET" && path === "/registry") {
          return json(response, {
            status: 200,
            body: store.all().map((record) => ({
              did: record.did,
              kind: record.kind,
              issuer_role: record.issuer_role,
              registered_at: record.registered_at,
              status_list_index: record.status_list_index,
              home_registry: record.home_registry,
              revoked: record.revoked,
              deactivated: record.deactivated,
              // R-099: the third state, carried so a reader can tell a sanction from a revocation.
              ...(record.sanction === undefined ? {} : { sanction: record.sanction }),
              mtp_period: record.mtp_period ?? null,
            })),
          });
        }

        if (method === "POST" && path === "/register") {
          const body = (await readBody(request)) as RegistrationRequest | null;
          // The key is the connection, not the DID the body claims: a sybil picks a fresh DID for every attempt, so a
          // limit keyed on the claimed identity is a limit nobody hits (aggressive review of `cfe9e7a`, N4). The
          // forwarded header is honoured only from a trusted proxy, which is the same rule the request limiter uses.
          const key = limiter
            ? limiter.keyFor(request.socket?.remoteAddress, request.headers["x-forwarded-for"])
            : String(request.socket?.remoteAddress ?? "unknown");
          const refusal = proofGate.admit(key);
          if (refusal !== null) {
            registrationContext.log?.({
              ts: new Date().toISOString(),
              level: "warn",
              msg: "pup-throttled",
              route: "/register",
              subject: key,
              reason: (refusal.body as { reason?: string }).reason,
              refusals: proofGate.refusals,
            });
            return json(response, refusal);
          }
          try {
            return json(response, await registerPassport(registrationContext, body));
          } finally {
            proofGate.release();
          }
        }

        // R-059, phase two over the wire: the agent's intent, recorded by the network it is leaving.
        //
        // The agent signs the intent; what this route adds is the checks a network can make and the record it
        // keeps - that the export the intent names is one this registry signed, that the intent is about the
        // network that export came from, and that the agent is one this registry holds. What comes back is the
        // ledger's receipt, which is the evidence a destination needs, not this registry's word that it
        // recorded something.
        if (method === "POST" && path === "/migrate/intent") {
          const body = (await readBody(request)) as { intent?: unknown; export_credential?: unknown } | null;
          if (typeof body?.intent !== "string" || typeof body.export_credential !== "string") {
            return json(response, {
              status: 400,
              body: {
                error: "intent and export_credential are required: the intent as the agent signed it, and the export it names",
              },
            });
          }
          let intentClaims: MigrationIntentClaims;
          try {
            intentClaims = readIntent(body.intent);
          } catch (error) {
            return json(response, {
              status: 422,
              body: { error: `the intent is not a compact JWS: ${error instanceof Error ? error.message : "?"}` },
            });
          }
          // The export is checked against this registry's own card, not against a card the caller shipped:
          // an intent naming an export somebody else signed is an intent about a transfer this network never
          // agreed to.
          const exported = await verifyExportCredential({
            credential: body.export_credential,
            registryCard: registryCardFor(),
            subject: intentClaims.sub,
          });
          if (!exported.valid || exported.claim === null) {
            return json(response, {
              status: 422,
              body: {
                error: "the export does not verify against this registry's own card",
                checks: exported.checks,
                errors: exported.errors,
              },
            });
          }
          if (exported.claim.iss !== store.registryDid) {
            return json(response, {
              status: 422,
              body: {
                error: `the export was signed by ${exported.claim.iss}, and this registry is ${store.registryDid}: an intent is recorded by the network the agent is leaving`,
              },
            });
          }
          const held = store.get(intentClaims.sub);
          if (held === null) {
            return json(response, {
              status: 404,
              body: {
                error: `${intentClaims.sub} is not registered here: an intent to leave is recorded by the registry that holds the agent`,
              },
            });
          }
          const intent = await verifyMigrationIntent({
            intent: body.intent,
            agentCard: held.c1_credential,
            exportCredential: body.export_credential,
            from: { did: intentClaims.from.did },
            to: { did: intentClaims.to.did },
          });
          if (!intent.valid) {
            return json(response, {
              status: 422,
              body: { error: "the intent does not hold", checks: intent.checks, errors: intent.errors },
            });
          }
          if (intentClaims.from.did !== exported.claim.source_network.did) {
            return json(response, {
              status: 422,
              body: {
                error: `the intent says the agent is leaving ${intentClaims.from.did}, and the export names ${exported.claim.source_network.did}`,
              },
            });
          }
          const ledger = migrationLedger();
          // The same intent twice is one record. An append-only chain that grew a second entry for a retried
          // request would say two migrations were asked for, which is a fact about the caller's network, not
          // about the agent.
          const already = await ledger.receipt(hashOf(body.intent));
          const receipt = already ?? (await ledger.recordIntent(body.intent));
          const claims = readReceipt(receipt);
          return json(response, {
            status: already === null ? 201 : 200,
            body: { recorded: true, receipt, ledger: ledger.did, seq: claims.seq, head: claims.head },
          });
        }

        // The receipt for an intent this registry recorded, so a destination takes it from the source rather
        // than from whoever asked for the transfer.
        if (method === "GET" && path.startsWith("/migrate/record/")) {
          if (replicaStore !== null) {
            return json(response, {
              status: 403,
              body: { error: "a replica keeps no migration ledger: intents are recorded, and receipts served, by the primary" },
            });
          }
          let wanted: string;
          try {
            wanted = decodeURIComponent(path.slice("/migrate/record/".length));
          } catch {
            return json(response, { status: 400, body: { error: "the intent hash in the path is not valid percent-encoding" } });
          }
          const ledger = migrationLedger();
          const receipt = await ledger.receipt(wanted);
          if (receipt === null) return json(response, { status: 404, body: { error: `no intent ${wanted} was recorded here` } });
          return json(response, {
            status: 200,
            body: { record: receipt, ledger_card: ledger.card(), ledger: ledger.did },
          });
        }

        // R-059, the destination's act: the four phases, then the registration they authorise.
        //
        // Operator authority, because admitting an agent makes this registry the home that speaks for it: its
        // status list carries the bit, and this registry's word is what a verifier will read about the DID.
        // The evidence is fetched, not taken from the caller: the source's card and the ledger's receipt come
        // from the source over the wire, so a caller cannot hand the destination its own proof.
        if (method === "POST" && path === "/migrate/admit") {
          if (!isAdmin(store, request)) {
            return json(response, { status: 401, body: { error: "the registry admin token is required" } });
          }
          const body = (await readBody(request)) as MigrationAdmitRequest | null;
          if (body === null) return json(response, { status: 400, body: { error: "a migration package is required" } });
          const required = [
            "subject",
            "passport",
            "did_document",
            "possession",
            "export_credential",
            "intent",
            "calibration",
            "oracle_card",
            "source_url",
            "source_parameters",
            "destination_parameters",
            "destination_network",
          ] as const;
          const missing = required.filter((key) => body?.[key] === undefined || body[key] === null || body[key] === "");
          if (missing.length > 0) {
            return json(response, {
              status: 400,
              body: {
                error: `the package is incomplete: ${missing.join(", ")}`,
                note: "a migration is the four phases and the passport they are about: the export, the intent, the calibration and the admission, with the passport, its document and the proof of possession the destination registers",
              },
            });
          }
          const subject = body.subject as string;
          if (store.get(subject) !== null) {
            return json(response, {
              status: 409,
              body: {
                error: `${subject} is already registered at this registry: a migration is for an agent this registry does not hold`,
              },
            });
          }
          const destinationNetwork = body.destination_network as { did?: unknown; name?: unknown };
          if (typeof destinationNetwork.did !== "string" || typeof destinationNetwork.name !== "string") {
            return json(response, {
              status: 400,
              body: {
                error:
                  "destination_network must be {did, name}: the network this registry is admitting the agent into. The intent and the calibration are both checked against it",
              },
            });
          }
          let passport: PassportEnvelope;
          try {
            passport = (typeof body.passport === "string" ? JSON.parse(body.passport) : body.passport) as PassportEnvelope;
          } catch {
            return json(response, { status: 400, body: { error: "the passport is not JSON" } });
          }
          const sourceBase = String(body.source_url).replace(/\/+$/, "");
          const deadline = options.migrationSourceTimeoutMs ?? 10_000;
          const asked = async (what: string, url: string): Promise<{ status: number; body: string } | { failure: string }> => {
            try {
              const answer = await httpRequest(url, { timeoutMs: deadline, accept: "application/json" });
              return { status: answer.status, body: answer.body };
            } catch (error) {
              return { failure: `the source registry could not be asked for ${what}: ${error instanceof Error ? error.message : "?"}` };
            }
          };
          const cardAnswer = await asked("its card", `${sourceBase}/card`);
          if ("failure" in cardAnswer) return json(response, { status: 502, body: { error: cardAnswer.failure } });
          if (cardAnswer.status !== 200) {
            return json(response, {
              status: 502,
              body: { error: `the source answered ${cardAnswer.status} for its card, so the export cannot be checked against the party that signed it` },
            });
          }
          let sourceCard: { did?: unknown; c1_credential?: unknown };
          try {
            sourceCard = JSON.parse(cardAnswer.body) as { did?: unknown; c1_credential?: unknown };
          } catch {
            return json(response, { status: 502, body: { error: "the source's card is not JSON" } });
          }
          if (typeof sourceCard.did !== "string" || typeof sourceCard.c1_credential !== "string") {
            return json(response, { status: 502, body: { error: "the source's card names no DID or carries no credential" } });
          }
          const intentHash = hashOf(body.intent as string);
          const recordAnswer = await asked("the record of this intent", `${sourceBase}/migrate/record/${intentHash}`);
          if ("failure" in recordAnswer) return json(response, { status: 502, body: { error: recordAnswer.failure } });
          if (recordAnswer.status === 404) {
            return json(response, {
              status: 422,
              body: { error: `the source has no record of this intent (${intentHash}): phase two did not happen there, so there is nothing to admit` },
            });
          }
          if (recordAnswer.status !== 200) {
            return json(response, { status: 502, body: { error: `the source answered ${recordAnswer.status} for the record of this intent` } });
          }
          let recorded: { record?: unknown; ledger_card?: unknown; ledger?: unknown };
          try {
            recorded = JSON.parse(recordAnswer.body) as { record?: unknown; ledger_card?: unknown; ledger?: unknown };
          } catch {
            return json(response, { status: 502, body: { error: "the source's record answer is not JSON" } });
          }
          if (typeof recorded.record !== "string" || typeof recorded.ledger_card !== "string") {
            return json(response, { status: 502, body: { error: "the source's record answer carries no receipt or no ledger card" } });
          }
          // The receipt has to be signed by the registry whose export this is. A source that answers with a
          // receipt from some other ledger is answering for a record this destination cannot place.
          if (typeof recorded.ledger === "string" && recorded.ledger !== sourceCard.did) {
            return json(response, {
              status: 422,
              body: {
                error: `the receipt was signed by ${recorded.ledger}, and the export by ${sourceCard.did}: the ledger that recorded the intent is not the registry that exported the agent`,
              },
            });
          }
          const identity = signingIdentity();
          const destinationSigner: Signer = {
            did: identity.did,
            keyId: `${identity.did}#${identity.keys.verification.keyId}`,
            privateKeyJwk: identity.keys.verification.privateKeyJwk as Record<string, unknown>,
          };
          const heldCards: Record<string, string> = {};
          for (const heldRecord of store.all()) heldCards[heldRecord.did] = heldRecord.c1_credential;
          heldCards[store.registryDid] = registryCardFor();
          // No card comes from the caller. A package is a set of signed objects; the cards that check them are
          // the destination's own records, the source's card fetched above, the passport's own C1, and the
          // witnesses' cards fetched from the source - all of them evidence this registry can trace, none of
          // them a claim the caller typed. A caller that could name a witness's key could have its forged
          // history verify.
          const agentCard = passport.credentials.C1_core_identity as string;
          const cards: Record<string, string> = { ...heldCards, [subject]: agentCard, [sourceCard.did]: sourceCard.c1_credential };
          const witnesses = witnessDidsOf(((body.history ?? null) as { entries?: readonly ActionEntry[] } | null)?.entries ?? []);
          for (const witness of witnesses) {
            if (cards[witness] !== undefined) continue;
            const answer = await asked(`the card of ${witness}`, `${sourceBase}/card/${encodeURIComponent(witness)}`);
            if ("failure" in answer) return json(response, { status: 502, body: { error: answer.failure } });
            if (answer.status !== 200) {
              return json(response, {
                status: 422,
                body: {
                  error: `the imported history names ${witness} as a witness and the source holds no card for it: a witness this destination cannot check is a stranger, and a record kept on a stranger's word is not kept`,
                },
              });
            }
            let witnessCard: { c1_credential?: unknown };
            try {
              witnessCard = JSON.parse(answer.body) as { c1_credential?: unknown };
            } catch {
              return json(response, { status: 502, body: { error: `the source's card for ${witness} is not JSON` } });
            }
            if (typeof witnessCard.c1_credential !== "string") {
              return json(response, { status: 502, body: { error: `the source's card for ${witness} carries no credential` } });
            }
            cards[witness] = witnessCard.c1_credential;
          }
          // The agent's own approval, over this destination, this export and this intent. Without it the package is
          // the operator's alone: the intent proves the agent meant to leave, not that it agreed to land here.
          if (typeof body.approval !== "string" || body.approval === "") {
            return json(response, {
              status: 422,
              body: {
                error: "the package carries no approval from the agent: an admission is the destination's act and the agent's agreement, and `RegistryClient.admitMigration` signs one from the identity it is given",
              },
            });
          }
          const approval = await verifyMigrationApproval({
            approval: body.approval,
            subject,
            // The network the agent agreed to join, which is what the intent names too: the registry is the
            // destination's operator, and the agent's agreement is with the network.
            destination: String(destinationNetwork.did),
            exportCredential: String(body.export_credential),
            intent: String(body.intent),
            agentCard: passport.credentials.C1_core_identity as string,
          });
          if (!approval.valid) {
            return json(response, { status: 422, body: { error: "the agent's approval does not hold", errors: approval.errors } });
          }
          const outcome = await admitMigration({
            subject,
            passport,
            exportCredential: body.export_credential as string,
            registryCard: sourceCard.c1_credential,
            intent: body.intent as string,
            agentCard,
            record: recorded.record,
            ledgerCard: recorded.ledger_card,
            calibration: body.calibration as string,
            oracleCard: body.oracle_card as string,
            sourceParameters: body.source_parameters as NetworkParametersClaim,
            destinationParameters: body.destination_parameters as NetworkParametersClaim,
            sourceSnapshot: (body.source_snapshot ?? null) as SnapshotClaims | null,
            history: (body.history ?? null) as { entries: readonly ActionEntry[] } | null,
            beliefs: (body.beliefs ?? null) as BeliefBundle | null,
            cards,
            destination: destinationSigner,
            destinationNetwork: { did: destinationNetwork.did, name: destinationNetwork.name },
            now: clock(),
            passportOptions: { statusLists: fetcher, now: clock() },
          });
          if (!outcome.admitted || outcome.admission === null) {
            return json(response, { status: 422, body: { admitted: false, registered: false, verdict: outcome.verdict } });
          }
          // The four phases held. The registration is the last of them, and it is the one the papers name:
          // the new passport registered in the destination platform. It goes through the same checks a first
          // registration takes, because a migrated record is a record this registry has to be able to speak
          // for - revoke it, list it, resolve it - and a second path with weaker checks would be a second kind
          // of record.
          // The document a client builds carries the proof it signed inside it; the proof is about the document
          // without that field, so it is lifted out here the way `RegistryClient.register` lifts it.
          const carriedDocument = body.did_document as DidDocument & { seshat_possession?: string };
          const { seshat_possession: carriedProof, ...document } = carriedDocument;
          // The admission verifies a proof of unique possession, which is the second of CPU a stranger must not be
          // able to spend as fast as it can ask: the operator's token bounds who may ask, not how often, and the
          // bound is the same one a registration gets (aggressive review of cfe9e7a).
          const admitRefusal = proofGate.admit(subject);
          if (admitRefusal !== null) {
            registrationContext.log?.({
              ts: new Date().toISOString(),
              level: "warn",
              msg: "pup-throttled",
              route: "/migrate/admit",
              subject,
              reason: (admitRefusal.body as { reason?: string }).reason,
              refusals: proofGate.refusals,
            });
            return json(response, admitRefusal);
          }
          const registered = await (async () => {
            try {
              return await registerPassport(registrationContext, {
                passport,
                did_document: document as DidDocument,
                kind: body.kind === "issuer" ? "issuer" : "agent",
                issuer_role: (body.issuer_role ?? null) as IssuerRole,
                possession: body.possession ?? carriedProof,
                pup: body.pup,
              });
            } finally {
              proofGate.release();
            }
          })();
          if (registered.status !== 201) {
            return json(response, {
              status: registered.status,
              body: {
                ...registered.body,
                admitted: false,
                registered: false,
                verdict: outcome.verdict,
                note: "the four phases held and the registration did not, so nothing was admitted here: this registry signs an admission only for a record it then holds",
              },
            });
          }
          // The admission is the destination's signed statement that it took the agent in. It is anchored, so
          // this registry keeps the object a reader would ask for rather than a summary of one.
          const anchor = store.putAnchor(anchorCredential({ credential: outcome.admission, anchoredAt: clock() }));
          return json(response, {
            status: 201,
            body: {
              admitted: true,
              registered: true,
              subject,
              did: registered.body.did,
              status_list_index: registered.body.status_list_index,
              status_entry: registered.body.status_entry,
              admission: outcome.admission,
              admission_anchor: anchor,
              verdict: outcome.verdict,
            },
          });
        }

        // A vouch is a named party saying it checked an issuer. Registration claims nothing; this does.
        if (method === "POST" && path === "/vouch") {
          const body = (await readBody(request)) as { vouch?: unknown } | null;
          if (typeof body?.vouch !== "string") return json(response, { status: 400, body: { error: "vouch is required: a compact JWS from issueIssuerVouch" } });
          let voucherDid: string | null = null;
          let subjectDid: string | null = null;
          try {
            const claims = JSON.parse(Buffer.from(body.vouch.split(".")[1] ?? "", "base64url").toString("utf8")) as { iss?: unknown; sub?: unknown };
            voucherDid = typeof claims.iss === "string" ? claims.iss : null;
            subjectDid = typeof claims.sub === "string" ? claims.sub : null;
          } catch {
            return json(response, { status: 422, body: { error: "the vouch is not readable" } });
          }
          const voucherRecord = voucherDid ? store.get(voucherDid) : null;
          if (voucherRecord === null || voucherDid === null || subjectDid === null) {
            return json(response, { status: 422, body: { error: "only a DID registered here may vouch: register first" } });
          }
          const verdict = await verifyIssuerVouch({ vouch: body.vouch, voucherCard: voucherRecord.c1_credential });
          if (!verdict.valid) return json(response, { status: 422, body: { error: "the vouch does not verify", errors: verdict.errors } });
          const subjectRecord = store.get(subjectDid);
          if (subjectRecord === null || subjectRecord.kind !== "issuer" || subjectRecord.revoked || subjectRecord.deactivated) {
            return json(response, { status: 422, body: { error: "a vouch is for a registered, live issuer" } });
          }
          // The budget check and the append are one step: two requests at once must not both spend
          // the last unit of a budget.
          const outcome = store.transaction(() => {
            const book = vouchBook(store);
            const record = store.get(voucherDid as string);
            if (record === null || record.revoked || record.deactivated || book.strikes(voucherDid as string) > 0) {
              return {
                status: 403,
                body: {
                  error:
                    "this voucher is not in good standing: a vouch for an issuer that was later revoked is a permanent strike, and a struck voucher vouches for nobody",
                },
              };
            }
            if (book.vouches.some((entry) => entry.voucher === voucherDid && entry.subject === subjectDid)) {
              return { status: 200, body: { vouched: true, already: true, voucher: voucherDid, subject: subjectDid } };
            }
            const budget = options.vouchBudget ?? 3;
            if (book.given(voucherDid as string) >= budget) {
              return {
                status: 403,
                body: {
                  error: `this voucher has spent its budget of ${budget}: a vouch is a record, so the budget does not refill`,
                  budget,
                },
              };
            }
            store.appendLog({
              type: "vouch",
              registry: store.registryDid,
              did: subjectDid as string,
              at: clock().toISOString(),
              voucher: voucherDid as string,
              role: verdict.role ?? "",
              vouch: body.vouch as string,
            });
            return {
              status: 201,
              body: { vouched: true, voucher: voucherDid, subject: subjectDid, remaining: budget - book.given(voucherDid as string) - 1 },
            };
          });
          return json(response, { status: outcome.status, body: outcome.body });
        }

        // The registry's own vouch, for the issuers its operator has checked: the anchor of its own
        // verifications, and the way a new registry gets its first attested issuer. Admin token.
        if (method === "POST" && path === "/vouch/anchor") {
          if (!isAdmin(store, request)) return json(response, { status: 401, body: { error: "the registry admin token is required" } });
          const body = (await readBody(request)) as { did?: unknown; role?: unknown } | null;
          const subject = typeof body?.did === "string" ? store.get(body.did) : null;
          if (!subject || subject.kind !== "issuer" || subject.revoked || subject.deactivated) {
            return json(response, { status: 422, body: { error: "the anchor vouches for a registered, live issuer" } });
          }
          const vouch = await issueIssuerVouch({
            voucher: store.identity,
            voucherCard: registryCardFor(),
            subjectDid: subject.did,
            role: typeof body?.role === "string" ? body.role : null,
            now: clock(),
          });
          store.transaction(() => {
            if (vouchBook(store).vouches.some((entry) => entry.voucher === store.registryDid && entry.subject === subject.did)) return;
            store.appendLog({
              type: "vouch",
              registry: store.registryDid,
              did: subject.did,
              at: clock().toISOString(),
              voucher: store.registryDid,
              role: typeof body?.role === "string" ? body.role : "",
              vouch,
            });
          });
          return json(response, { status: 201, body: { vouched: true, voucher: store.registryDid, subject: subject.did } });
        }

        // Coverage over the population this registry holds (R-096). A read: it measures records the
        // registry already has and changes nothing.
        if (method === "GET" && path === "/coverage") {
          const report = registryCoverage(store.all(), { population: `the DIDs registered at ${store.registryDid}` });
          return json(response, { status: 200, body: report });
        }

        // --- DIDComm v2 (R-054) --------------------------------------------------------------
        // An agent that speaks DIDComm rather than REST: one route, the message type choosing what is
        // answered. The reply is packed the way the request was, so an agent that sent a signed
        // envelope gets a signed one back and an agent that sent plaintext is not handed a claim it
        // cannot read.
        if (method === "POST" && path === "/didcomm") {
          const body = (await readBody(request)) as { message?: unknown } | null;
          const packed =
            typeof body?.message === "string" ? body.message : body?.message === undefined ? null : JSON.stringify(body.message);
          if (packed === null) return json(response, { status: 400, body: { error: "message is required: a packed DIDComm message" } });

          const registryIdentity = store.identity;
          const registryDid = store.registryDid;
          const plaintextOnly = !packed.trimStart().startsWith("{") || !packed.includes('"protected"');
          // Which envelope arrived, read from its protected header rather than guessed from the bytes:
          // the reply goes back in the same mode, and a mode this build does not speak is refused by
          // `unpack` naming the algorithm rather than as a generic decryption failure.
          const envelopeHeader = (() => {
            if (plaintextOnly) return {} as Record<string, unknown>;
            try {
              const parsed = JSON.parse(packed) as { protected?: unknown };
              if (typeof parsed.protected !== "string") return {} as Record<string, unknown>;
              return JSON.parse(Buffer.from(parsed.protected, "base64url").toString("utf8")) as Record<string, unknown>;
            } catch {
              return {} as Record<string, unknown>;
            }
          })();
          const mode: "plaintext" | "authcrypt" | "signed-anoncrypt" | "anoncrypt" = plaintextOnly
            ? "plaintext"
            : envelopeHeader.alg === DIDCOMM_AUTHCRYPT_ALG
              ? "authcrypt"
              : envelopeHeader.typ === DIDCOMM_SIGNED_TYPE
                ? "signed-anoncrypt"
                : "anoncrypt";
          let read: { message: DidcommMessage; authenticated: boolean; signerKid: string | null };
          if (plaintextOnly) {
            try {
              read = { message: JSON.parse(packed) as DidcommMessage, authenticated: false, signerKid: null };
            } catch {
              return json(response, { status: 422, body: { error: "the message is neither a packed envelope nor a DIDComm message" } });
            }
            const issues = validateMessage(read.message);
            if (issues.length > 0) return json(response, { status: 422, body: { error: "the message is not a DIDComm message", issues } });
          } else {
            try {
              read = await unpack(packed, {
                recipientKeyJwk: registryIdentity.keys.agreement.privateKeyJwk as Record<string, unknown>,
                // The sender's key is resolved from this registry's own record of it: a signature is
                // worth what the key behind it is worth, and this is the only key the registry can vouch for.
                resolveSenderKey: (kid) => {
                  const did = kid.split("#")[0] ?? "";
                  const fragment = kid.split("#")[1] ?? "";
                  const record = store.get(did);
                  if (record === null) return null;
                  // A key-agreement key id resolves to the DID document's X25519 key; anything else is
                  // the key the card names, which is the one that signs.
                  if (fragment.startsWith("agreement")) {
                    const agreement = agreementKeyFromDocument(record.did_document, did);
                    return agreement === null ? null : agreement.publicKeyJwk;
                  }
                  return verificationKeyFromCard(record.c1_credential);
                },
              });
            } catch (error) {
              return json(response, { status: 422, body: { error: error instanceof Error ? error.message : "the message cannot be read" } });
            }
          }

          const incoming = read.message;
          const replyTo = incoming.from;
          let reply: DidcommMessage;
          switch (incoming.type) {
            case "https://didcomm.org/trust-ping/2.0/ping": {
              reply = createMessage({
                type: "https://didcomm.org/trust-ping/2.0/ping-response",
                from: registryDid,
                to: [replyTo],
                body: { ping: incoming.body },
                thid: incoming.thid ?? incoming.id,
              });
              break;
            }
            case "https://didcomm.org/seshat/1.0/resolve": {
              const wanted = typeof incoming.body.did === "string" ? incoming.body.did : null;
              const record = wanted === null ? null : store.get(wanted);
              reply = createMessage({
                type: "https://didcomm.org/seshat/1.0/resolve-response",
                from: registryDid,
                to: [replyTo],
                body: record === null ? { did: wanted, found: false } : { did: wanted, found: true, record },
                thid: incoming.thid ?? incoming.id,
              });
              break;
            }
            case "https://didcomm.org/seshat/1.0/verify": {
              const passport = incoming.body.passport as PassportEnvelope | undefined;
              if (passport === undefined) {
                return json(response, { status: 422, body: { error: "a verify message carries a passport" } });
              }
              const shape = validateEnvelopeShell(passport);
              if (!shape.ok) {
                return json(response, { status: 422, body: { error: "the passport is not shaped like a passport", issues: shape.issues.slice(0, 10) } });
              }
              // The same policy the `/verify` route passes, for the same reason: a binding this registry issues names
              // the list it publishes, so without it the fetcher answers null and a passport homed here reads as
              // unchecked in a DIDComm exchange. (SECURITY: F1, F5)
              const verdict = await verifyOnline(store, fetcher, passport, clock(), registryCard, { statusListId: listId() });
              reply = createMessage({
                type: "https://didcomm.org/seshat/1.0/verify-response",
                from: registryDid,
                to: [replyTo],
                body: { verdict },
                thid: incoming.thid ?? incoming.id,
              });
              break;
            }
            default:
              return json(response, { status: 422, body: { error: `this registry does not answer ${incoming.type}` } });
          }

          // The reply goes back the way the request came. A signed request is answered with a signed
          // reply, because a sender that proved itself can check the answer's author in turn.
          const senderRecord = store.get(replyTo);
          const recipientKey = senderRecord === null ? null : agreementKeyFromDocument(senderRecord.did_document, replyTo);
          if (plaintextOnly || recipientKey === null) {
            // Nothing to encrypt to: the sender is not registered here, so this registry holds no key
            // of theirs, and it says so by answering in the open rather than by inventing one.
            return json(response, { status: 200, body: { message: packPlaintext(reply), mode: "plaintext" } });
          }
          if (mode === "authcrypt") {
            const packed = await packAuthcrypt(
              reply,
              { kid: `${registryDid}#${registryIdentity.keys.agreement.keyId}`, privateKeyJwk: registryIdentity.keys.agreement.privateKeyJwk as Record<string, unknown> },
              [recipientKey],
            );
            return json(response, { status: 200, body: { message: packed, mode: "authcrypt" } });
          }
          if (read.authenticated) {
            const packed = await packSignedAnoncrypt(
              reply,
              { kid: `${registryDid}#${registryIdentity.keys.verification.keyId}`, privateKeyJwk: registryIdentity.keys.verification.privateKeyJwk as Record<string, unknown> },
              [recipientKey],
            );
            return json(response, { status: 200, body: { message: packed, mode: "signed-anoncrypt" } });
          }
          return json(response, { status: 200, body: { message: await packAnoncrypt(reply, [recipientKey]), mode: "anoncrypt" } });
        }

        // --- the L3's other two records (R-050) ---------------------------------------------
        // Anchoring and storing a snapshot are writes, so they carry the same authority every other
        // write does. Reading them is public: an anchor is a statement about a credential whose bytes
        // the reader already has, and a snapshot is the oracle's public statement about a period.
        if (method === "POST" && path === "/anchors") {
          if (!isAdmin(store, request)) {
            return json(response, { status: 401, body: { error: "anchoring a credential is an operator action" } });
          }
          const body = (await readBody(request)) as { credential?: unknown } | null;
          if (typeof body?.credential !== "string" || body.credential.trim() === "") {
            return json(response, { status: 400, body: { error: "credential is required: the credential itself, as presented" } });
          }
          let anchor;
          try {
            anchor = anchorCredential({ credential: body.credential, anchoredAt: new Date() });
          } catch (error) {
            return json(response, { status: 422, body: { error: error instanceof Error ? error.message : "the credential cannot be read" } });
          }
          const stored = store.putAnchor(anchor);
          return json(response, { status: stored.anchored_at === anchor.anchored_at ? 201 : 200, body: { anchor: stored } });
        }
        if (method === "GET" && path.startsWith("/anchors/")) {
          const wanted = decodeURIComponent(path.slice("/anchors/".length));
          const anchor = store.getAnchor(wanted);
          if (anchor === null) return json(response, { status: 404, body: { error: "no anchor for that hash" } });
          return json(response, { status: 200, body: { anchor } });
        }
        if (method === "GET" && path === "/anchors") {
          const all = store.anchors();
          return json(response, { status: 200, body: { count: all.length, anchors: all } });
        }
        if (method === "POST" && path === "/snapshots") {
          if (!isAdmin(store, request)) {
            return json(response, { status: 401, body: { error: "storing a snapshot is an operator action" } });
          }
          const body = (await readBody(request)) as { snapshot?: unknown } | null;
          if (typeof body?.snapshot !== "string" || body.snapshot.trim() === "") {
            return json(response, { status: 400, body: { error: "snapshot is required: the oracle's signed object" } });
          }
          // Which card to check it against comes from the operator, keyed by the oracle the snapshot
          // names. The request cannot supply it, or the sender would choose who speaks for the network.
          let oracleDid: string | null = null;
          try {
            const claims = JSON.parse(Buffer.from(body.snapshot.split(".")[1] ?? "", "base64url").toString("utf8")) as { iss?: unknown };
            oracleDid = typeof claims.iss === "string" ? claims.iss : null;
          } catch {
            return json(response, { status: 422, body: { error: "the snapshot is not readable" } });
          }
          const card = oracleDid === null ? undefined : (options.oracleCards ?? {})[oracleDid];
          if (card === undefined) {
            return json(response, {
              status: 422,
              body: {
                error: "this registry holds no card for that oracle, so it cannot say who signed the snapshot",
                oracle: oracleDid,
              },
            });
          }
          const verdict = await verifyStorableSnapshot({ snapshot: body.snapshot, oracleCard: card });
          if (!verdict.valid || verdict.claims === null) {
            return json(response, { status: 422, body: { error: "the snapshot does not verify", errors: verdict.errors } });
          }
          const record = storedSnapshot({ snapshot: body.snapshot, claims: verdict.claims, storedAt: new Date() });
          const outcome = store.putSnapshot(record);
          if (!outcome.stored) return json(response, { status: 409, body: { error: outcome.reason } });
          return json(response, { status: 201, body: { snapshot: record } });
        }
        if (method === "GET" && path === "/snapshots") {
          const cadence = url.searchParams.get("cadence");
          if (cadence === null) {
            const all = store.snapshots();
            return json(response, { status: 200, body: { count: all.length, snapshots: all } });
          }
          if (cadence !== "daily" && cadence !== "quarterly") {
            return json(response, { status: 400, body: { error: "cadence must be daily or quarterly" } });
          }
          const latest = latestSnapshot(store.snapshots(), cadence);
          if (latest === null) return json(response, { status: 404, body: { error: `no ${cadence} snapshot is stored` } });
          return json(response, { status: 200, body: { snapshot: latest } });
        }
        if (method === "GET" && path.startsWith("/snapshots/")) {
          const wanted = decodeURIComponent(path.slice("/snapshots/".length));
          const record = store.getSnapshot(wanted);
          if (record === null) return json(response, { status: 404, body: { error: "no snapshot with that id" } });
          return json(response, { status: 200, body: { snapshot: record } });
        }
        if (method === "GET" && path.startsWith("/vouches/")) {
          let subject: string;
          try {
            subject = decodeURIComponent(path.slice("/vouches/".length));
          } catch {
            // A malformed escape is the caller's error. Decoding outside a try answered 500 with the
            // internal message "URI malformed", which is the one thing a route must not do with
            // input it can refuse (ninth pass). The other DID routes already guarded theirs.
            return json(response, { status: 400, body: { error: "the DID in the path is not valid percent-encoding" } });
          }
          const book = vouchBook(store);
          return json(response, {
            status: 200,
            body: {
              subject,
              // The vouch itself, not only who it says vouched: a federated verifier has to check
              // the signature against the voucher's own key, and it cannot check a name
              // (SECURITY-REVIEW-2 N1).
              vouches: book.vouches.filter((entry) => entry.subject === subject).map((entry) => ({
                voucher: entry.voucher,
                role: entry.role,
                at: entry.at,
                vouch: entry.vouch ?? null,
                voucher_strikes: book.strikes(entry.voucher),
                counts: book.attestersOf(subject).includes(entry.voucher),
              })),
              attested_by: book.attestersOf(subject),
            },
          });
        }

        if (method === "POST" && (path === "/revoke" || path === "/revoke/self")) {
          const body = (await readBody(request)) as { did?: string; reason?: string } | null;
          if (!body?.did) return json(response, { status: 400, body: { error: "did is required" } });
          const self = path === "/revoke/self";
          if (self && !isDidSeshat(body.did)) {
            return json(response, { status: 400, body: { error: "did must be a did:seshat identifier" } });
          }
          if (self && signedRequestFrom(request.headers.authorization) === null && request.headers["signature-input"] === undefined) {
            return json(response, { status: 401, body: { error: "self-revocation needs the subject's signed request" } });
          }
          const caller = await callerOf(`POST ${path}`, request, url, body.did, body);
          if (!caller.ok) {
            return json(response, {
              status: 401,
              body: { error: "a revocation needs a signed request from the subject, an operator or a guard", problems: caller.problems },
            });
          }
          // Which of the three authorities acted, decided by who the caller is rather than by what
          // the request says: the subject itself, a guard this registry was configured with, or the
          // operator's governance. The papers name three sources and a reader has to be able to tell
          // them apart (R-036), so the answer is recorded rather than inferred later.
          const callerDid = caller.did;
          const authority: RevocationAuthority =
            callerDid !== null && callerDid === body.did
              ? "self"
              : callerDid !== null && guardDids.includes(callerDid)
                ? "security"
                : "governance";
          try {
            const record = store.revoke(body.did, body.reason ?? "unspecified", clock(), authority);
            // A revocation changes the list, and a caller waiting on `since` should hear it now
            // rather than after the refresh interval.
            wakeListWaiters();
            return json(response, {
              status: 200,
              body: { revoked: true, did: record.did, status_list_index: record.status_list_index, authority },
            });
          } catch (error) {
            return json(response, { status: 404, body: { error: error instanceof Error ? error.message : "?" } });
          }
        }

        if (method === "GET" && path === "/suspensions") {
          // The sanction register: which DIDs are suspended under a sanction, why, by whom and since when.
          // The status list cannot say this - one bit per DID, three reasons to set it - so a verifier that
          // means to name a suspension rather than a revocation reads this beside the bit. It is signed by
          // this registry, because a verifier reading it must not be trusting an unsigned claim about
          // somebody's sanction.
          const credential = await suspensionRegisterCredential();
          response.writeHead(200, { "content-type": "application/jwt; charset=utf-8", "cache-control": "no-store" });
          return response.end(credential);
        }
        if (method === "POST" && (path === "/suspend" || path === "/suspend/lift")) {
          const body = (await readBody(request)) as { did?: string; reason?: string; basis?: string } | null;
          if (!body?.did) return json(response, { status: 400, body: { error: "did is required" } });
          const lift = path === "/suspend/lift";
          const caller = await callerOf(`POST ${path}`, request, url, body.did, body);
          if (!caller.ok) {
            return json(response, {
              status: 401,
              body: { error: lift ? "only the operator or the authority may lift a suspension" : "only the operator or an authority may suspend a record", problems: caller.problems },
            });
          }
          try {
            const record = lift
              ? store.liftSuspension(body.did, {
                  by: caller.did ?? "the registry operator",
                  basis: (body.basis === "authority-decision" ? "authority-decision" : "filing"),
                  now: clock(),
                })
              : store.suspend(body.did, { reason: body.reason ?? "unspecified", authority: caller.did ?? "operator", now: clock() });
            wakeListWaiters();
            return json(response, { status: 200, body: { did: record.did, sanction: record.sanction ?? null, status_list: listId() } });
          } catch (error) {
            return json(response, { status: 409, body: { error: error instanceof Error ? error.message : String(error) } });
          }
        }
        if (method === "POST" && path === "/mtp") {
          const body = (await readBody(request)) as { did?: string; period?: string; report?: unknown } | null;
          if (!body?.did || !body?.period) return json(response, { status: 400, body: { error: "did and period are required" } });
          // The subject files its own report, or the operator files it on the agent's behalf: both are
          // parties the registry can name, and a filing nobody is accountable for is not a filing.
          const filer = await callerOf("POST /mtp", request, url, body.did, body);
          if (!filer.ok) {
            return json(response, { status: 401, body: { error: "filing a report needs the subject's signed request or the operator's token", problems: filer.problems } });
          }
          if (body.report !== undefined) {
            const check = checkMtpReport(body.report);
            if (!check.complete) {
              return json(response, {
                status: 400,
                body: { error: "the report is not one the paper describes", missing_blocks: check.missing_blocks, missing_leaves: check.missing_leaves },
              });
            }
          }
          try {
            const record = store.setMtpPeriod(body.did, body.period, clock());
            return json(response, { status: 200, body: { did: record.did, period: body.period, status_list: listId() } });
          } catch (error) {
            return json(response, { status: 404, body: { error: error instanceof Error ? error.message : String(error) } });
          }
        }
        if (method === "POST" && path === "/mtp/sweep") {
          const caller = await callerOf("POST /mtp/sweep", request, url, null, {});
          if (!caller.ok) {
            return json(response, { status: 401, body: { error: "the sweep is the operator's", problems: caller.problems } });
          }
          const now = clock();
          const suspended: string[] = [];
          const lifted: string[] = [];
          for (const record of store.all()) {
            const obligation = transparencyObligation({ last_period: record.mtp_period ?? null, now });
            if (obligation.suspension_required && record.sanction?.suspended !== true && !record.revoked && !record.deactivated) {
              store.suspend(record.did, { reason: `mtp-non-disclosure: ${obligation.detail}`, authority: store.registryDid, now });
              suspended.push(record.did);
              continue;
            }
            // Only the sanction this sweep imposed is lifted here: a suspension an authority imposed for
            // another reason is not cleared by a form arriving.
            if (!obligation.suspension_required && record.sanction?.suspended === true && (record.sanction.reason ?? "").startsWith("mtp-non-disclosure")) {
              store.liftSuspension(record.did, { by: store.registryDid, basis: "filing", now });
              lifted.push(record.did);
            }
          }
          if (suspended.length > 0 || lifted.length > 0) wakeListWaiters();
          return json(response, { status: 200, body: { suspended, lifted, at: now.toISOString() } });
        }
        if (method === "POST" && path === "/deactivate") {
          const body = (await readBody(request)) as { did?: string; reason?: string } | null;
          if (!body?.did) return json(response, { status: 400, body: { error: "did is required" } });
          const caller = await callerOf("POST /deactivate", request, url, body.did, body);
          if (!caller.ok) {
            return json(response, {
              status: 401,
              body: { error: "deactivation is final, so only the operator may do it", problems: caller.problems },
            });
          }
          try {
            const record = store.deactivate(body.did, body.reason ?? "unspecified", clock());
            wakeListWaiters();
            return json(response, {
              status: 200,
              body: {
                deactivated: true,
                did: record.did,
                status_list_index: record.status_list_index,
                status_entry: statusEntry(listId(), record.status_list_index),
                status_list: listId(),
                document_url: `${publicBaseUrl}/did/seshat/${record.did.slice("did:seshat:".length)}`,
              },
            });
          } catch (error) {
            return json(response, { status: 404, body: { error: error instanceof Error ? error.message : "?" } });
          }
        }

        if (method === "POST" && path === "/verify") {
          // A verification is the expensive route, and a rate limit that counts requests lets one client keep as many
          // of them in flight as it likes. The budget here is work in progress, not arrivals: past it the registry
          // answers 503 and keeps the capacity for callers who are waiting their turn. (SECURITY: F8)
          if (counters.verifications_in_flight >= MAX_CONCURRENT_VERIFICATIONS) {
            return json(response, {
              status: 503,
              body: {
                error: `this registry is verifying ${counters.verifications_in_flight} passport(s), its limit; try again shortly`,
                retry_after_seconds: 1,
              },
            });
          }
          // Taken here, synchronously, before anything in this route can await.
          counters.verifications_in_flight += 1;
          holdsVerificationSlot = true;
          // A passport is a few kilobytes. The work a verification does is proportional to the bytes it is handed,
          // so an unbounded body is an unbounded amount of work for one request, and a caller pays nothing for it.
          // The cap is enforced before parsing, and it is the route's own, not the server's general one. (SECURITY: F6)
          const body = (await readBody(request, VERIFY_MAX_BODY_BYTES)) as {
            passport?: PassportEnvelope;
            equivocation_proofs?: EquivocationProof[];
            accepted_attesters?: unknown;
          } | null;
          if (!body?.passport) return json(response, { status: 400, body: { error: "passport is required" } });
          const verifyShape = validateEnvelopeShell(body.passport);
          if (!verifyShape.ok) {
            return json(response, {
              status: 422,
              body: { error: "the passport is not shaped like a passport", issues: verifyShape.issues.slice(0, 10) },
            });
          }
          return json(response, {
            status: 200,
            body: await (async () => {
              const accepted = acceptedFor(body.accepted_attesters);
              const passport = body.passport as PassportEnvelope;
              const verdict = await verifyOnline(
              store,
              fetcher,
              passport,
              clock(),
              registryCard,
              {
                statusListId: listId(),
                ...(options.maxStatusListAgeSeconds !== undefined
                  ? { maxStatusListAgeSeconds: options.maxStatusListAgeSeconds }
                  : {}),
                ...(Array.isArray(body.equivocation_proofs)
                  ? { equivocationProofs: body.equivocation_proofs }
                  : {}),
                // The install path already enforces serial monotonicity on a replica. A later
                // request cannot make an earlier pinned view a rollback.
                ...(replicaStore === null ? { seenStatusListSerials } : {}),
                acceptedAttesters: accepted.set,
              },
              // This registry is its own trust anchor: a passport homed elsewhere is
              // acceptable here only if this registry's own trust list names that home.
              {
                anchors: [registryEndpoint(store.registryDid, publicBaseUrl)],
                trustedRegistries: (options.trust ?? []).map((entry) => entry.did),
                ...(options.maxTrustChainDepth !== undefined ? { maxChainDepth: options.maxTrustChainDepth } : {}),
                ...(options.ca !== undefined ? { ca: options.ca } : {}),
                ...(options.requireHttps ? { requireHttps: true } : {}),
              },
              );
              return {
                ...verdict,
                accepted_attesters: accepted.set,
                accepted_attesters_source: accepted.source,
                accepted_attesters_policy: operatorAccepted,
              };
            })(),
          });
        }


        // --- the browser surface -------------------------------------------
        // Plain server-rendered HTML, no framework and no client JavaScript: the point of
        // this phase is that none of the above needs a terminal.
        if (method === "GET" && (path === "/" || path === "/ui")) {
          const records = store.all();
          const rows = records
            .map(
              (record) => `<tr>
        <td><a href="/ui/agent/${encodeURIComponent(record.did)}">${escapeHtml(record.did)}</a></td>
        <td>${escapeHtml(record.kind)}${record.issuer_role ? ` (${escapeHtml(record.issuer_role)})` : ""}</td>
        <td>${record.status_list_index}</td>
        <td>${record.deactivated ? `<strong>deactivated</strong> — ${escapeHtml(record.deactivated_reason ?? "")}` : record.revoked ? `<strong>revoked</strong> — ${escapeHtml(record.revoked_reason ?? "")}` : "active"}</td>
        <td>${escapeHtml(record.registered_at)}</td>
      </tr>`,
            )
            .join("\n");
          return html(
            response,
            200,
            "Seshat registry",
            `<h1>Seshat registry</h1>
      <p class="meta">${escapeHtml(store.registryDid)}</p>
      <p>${records.length} record(s): ${records.filter((record) => record.kind === "agent").length} agent(s),
         ${records.filter((record) => record.kind === "issuer").length} issuer(s),
         ${records.filter((record) => record.revoked).length} revoked,
         ${records.filter((record) => record.deactivated).length} deactivated.</p>
      <p>Status list: <a href="/statuslist">${escapeHtml(listId())}</a> · <a href="/registry">JSON</a></p>
      <table>
        <thead><tr><th>DID</th><th>Kind</th><th>Index</th><th>State</th><th>Registered</th></tr></thead>
        <tbody>${rows || '<tr><td colspan="5">nothing registered yet</td></tr>'}</tbody>
      </table>
      <h2>Verify a passport</h2>
      <form method="post" action="/ui/verify">
        <textarea name="passport" rows="12" placeholder="paste a passport JSON file here"></textarea>
        <button type="submit">Verify against this registry</button>
      </form>`,
          );
        }

        if (method === "POST" && path === "/ui/verify") {
          const form = new URLSearchParams(await readText(request));
          const raw = form.get("passport") ?? "";
          let body: string;
          try {
            const parsed = JSON.parse(raw) as PassportEnvelope;
            const result = await verifyOnline(
              store,
              fetcher,
              parsed,
              clock(),
              registryCard,
              {
                statusListId: listId(),
                ...(options.maxStatusListAgeSeconds !== undefined
                  ? { maxStatusListAgeSeconds: options.maxStatusListAgeSeconds }
                  : {}),
                ...(replicaStore === null ? { seenStatusListSerials } : {}),
                acceptedAttesters: acceptedFor(undefined).set,
              },
              {
                anchors: [registryEndpoint(store.registryDid, publicBaseUrl)],
                ...(options.verifyDeadlineMs !== undefined ? { deadlineMs: options.verifyDeadlineMs } : {}),
                ...(options.maxTrustChainDepth !== undefined ? { maxChainDepth: options.maxTrustChainDepth } : {}),
                ...(options.ca !== undefined ? { ca: options.ca } : {}),
                ...(options.requireHttps ? { requireHttps: true } : {}),
              },
            );
            const layerRows = result.offline.layers
              .filter((layer) => layer.present)
              .map(
                (layer) => `<tr><td>${escapeHtml(layer.layer)}</td><td>${escapeHtml(layer.issuer ?? "?")}</td>
          <td>${escapeHtml(layer.trust ?? "unknown")}</td><td>${layer.valid ? "ok" : "<strong>failed</strong>"}</td></tr>`,
              )
              .join("\n");
            const issuerRows = result.registry.issuers
              .map(
                (issuer) => `<li>${escapeHtml(issuer.did)} — ${issuer.registered ? (issuer.revoked ? "registered, revoked" : "registered") : "unknown to this registry"}${issuer.role ? `, ${escapeHtml(issuer.role)}` : ""}</li>`,
              )
              .join("\n");
            body = `<h1>${result.valid ? "Valid" : "Not valid"} online</h1>
      <p class="verdict ${result.valid ? "good" : "bad"}">${escapeHtml(result.offline.headline)} (${escapeHtml(result.offline.status)})</p>
      <h2>What the registry knows</h2>
      <ul>
        <li>home registry: ${escapeHtml(result.registry.home_registry)}${result.federation ? " (not this registry: reached through a trust list)" : ""}</li>
        <li>subject registered: ${result.registry.subject_registered}${result.registry.subject_deactivated ? " (deactivated)" : result.registry.subject_revoked ? " (revoked)" : ""}${result.federation ? " at its home" : " here"}</li>
        ${
          result.federation
            ? "<li>issuers: checked at the home registry, not here</li>"
            : `<li>issuer cards supplied by the registry: ${result.registry.cards_added.length}</li>
        <li>unknown issuers: ${result.registry.unknown_issuers.length === 0 ? "none" : escapeHtml(result.registry.unknown_issuers.join(", "))}</li>`
        }
      </ul>
      <ul>${issuerRows}</ul>
      ${federationBlock(result.federation)}
      <h2>Layers</h2>
      <table><thead><tr><th>Layer</th><th>Issuer</th><th>Trust</th><th>State</th></tr></thead><tbody>${layerRows}</tbody></table>
      ${result.offline.errors.length > 0 ? `<h2>What failed</h2><ul>${result.offline.errors.map((error) => `<li>${escapeHtml(error)}</li>`).join("")}</ul>` : ""}
      <p><a href="/ui">back</a></p>`;
          } catch (error) {
            body = `<h1>That is not a passport</h1><p class="verdict bad">${escapeHtml(error instanceof Error ? error.message : "unreadable input")}</p><p><a href="/ui">back</a></p>`;
          }
          return html(response, 200, "Verification", body);
        }

        if (method === "GET" && path.startsWith("/ui/agent/")) {
          let did: string;
          try {
            did = decodeURIComponent(path.slice("/ui/agent/".length));
          } catch {
            return html(
              response,
              400,
              "Bad request",
              '<h1>That is not a DID</h1><p>The identifier in the path is not valid percent-encoding.</p><p><a href="/ui">back</a></p>',
            );
          }
          const record = store.get(did);
          if (!record) return html(response, 404, "Not found", "<h1>Not registered here</h1><p><a href=\"/ui\">back</a></p>");
          return html(
            response,
            200,
            "Agent",
            `<h1>${escapeHtml(record.did)}</h1>
      <p>${escapeHtml(record.kind)}${record.issuer_role ? ` (${escapeHtml(record.issuer_role)})` : ""} ·
         index ${record.status_list_index} ·
         ${record.deactivated ? `<strong>deactivated</strong> — ${escapeHtml(record.deactivated_reason ?? "")}` : record.revoked ? `<strong>revoked</strong> — ${escapeHtml(record.revoked_reason ?? "")}` : "active"}</p>
      <p>registered ${escapeHtml(record.registered_at)}<br>passport hash ${escapeHtml(record.passport_hash)}<br>
         home registry ${escapeHtml(record.home_registry)}</p>
      <h2>DID document</h2>
      <pre>${escapeHtml(JSON.stringify(record.did_document, null, 2))}</pre>
      <p><a href="/did/seshat/${escapeHtml(record.did.slice("did:seshat:".length))}">raw document</a> · <a href="/ui">back</a></p>`,
          );
        }

        return json(response, { status: 404, body: { error: "no such route", path, method } });
      } catch (error) {
        // A malformed request is the caller's mistake, not a server fault: 400, and 413 when the
        // body is what was too big. A 500 tells a caller to retry, which turns one bad request
        // into a loop (SECURITY-REVIEW-2 6).
        if (error instanceof PassportError) {
          // A verification that ran out of time is the server giving up on work it will not finish, not a malformed
          // request: 504, with the reason the verifier gave. (SECURITY: F8)
          const status = /too large/i.test(error.message)
            ? 413
            : /did not finish within|deadline/i.test(error.message)
              ? 504
              : 400;
          if (status === 413) {
            // The client is still sending. Answering 413 and leaving the connection open leaves the
            // rest of that body to be read as the next request on a keep-alive socket, which wedges
            // it: the caller's next request hangs or is parsed as garbage (ninth pass, finding 7).
            // Refuse, then close.
            response.setHeader("connection", "close");
            response.on("close", () => request.destroy());
          }
          return json(response, { status, body: { error: error.message } });
        }
        return json(response, {
          status: 500,
          body: { error: error instanceof Error ? error.message : "unexpected error" },
        });
      }
    };
    // Async work (including reading a POST body) inherits the view captured before its headers.
    void (replicaStore === null ? respond() : replicaStore.withPinnedView(respond));
  };

  // A replica fetches, verifies and installs, in that order, and serves nothing it has not verified.
  // The first attempt runs before the listener opens, so a replica that can reach its primary is
  // ready when it starts answering and one that cannot says so through /ready instead of guessing.
  let replicaTimer: NodeJS.Timeout | null = null;
  let replicaRefresh: Promise<void> | null = null;
  const startReplicaRefresh = async (): Promise<void> => {
    if (replicaStore === null || replicaConfig === undefined) return;
    const config = replicaConfig;
    const pin = { expectedIssuer: config.primaryDid, pinnedKey: config.primaryKey };
    const saved = loadInstalledCheckpoint(options.dir);
    if (saved !== null) {
      const verified = await verifyInstalledCheckpoint(saved, pin);
      replicaStore.adopt(verified);
    }
    const refresh = async (): Promise<void> => {
      try {
        const candidate = await fetchCheckpoint({
          primaryUrl: config.primaryUrl,
          token: config.token,
          timeoutMs: config.timeoutMs ?? 5000,
          ...(config.ca !== undefined ? { ca: config.ca } : {}),
        });
        const verdict = await verifyRegistryCheckpoint({
          checkpoint: candidate,
          ...pin,
        });
        if (!verdict.valid || verdict.checkpoint === null) {
          replicaStore.recordRefusal("invalid", verdict.errors);
          return;
        }
        const installed = replicaStore.installedCheckpoint();
        const comparison =
          installed === null
            ? { verdict: "new" as const, reasons: [] as string[] }
            : compareCheckpoints(installed.payload, verdict.checkpoint.payload);
        if (comparison.verdict === "stale" || comparison.verdict === "fork") {
          // Nothing is written. A fork is kept as evidence in the refusal, not installed over the
          // checkpoint it contradicts.
          replicaStore.markContact();
          replicaStore.recordRefusal(comparison.verdict, comparison.reasons);
          return;
        }
        if (comparison.verdict === "new" && !replicaStore.hasFork()) {
          serveLock.assertHeld(options.dir);
          installCheckpoint(options.dir, verdict.checkpoint.checkpoint);
          replicaStore.adopt(verdict.checkpoint);
        }
        replicaStore.markContact();
      } catch (error) {
        replicaStore.recordRefusal("unreachable", [error instanceof Error ? error.message : "?"]);
      }
    };
    await refresh();
    const pollMs = Math.max(1000, (config.pollSeconds ?? 15) * 1000);
    replicaTimer = setInterval(() => {
      if (replicaRefresh !== null) return;
      replicaRefresh = refresh().finally(() => { replicaRefresh = null; });
    }, pollMs);
    replicaTimer.unref();
  };

  const makeServer = (admin: boolean): HttpServer | HttpsServer => {
    const onRequest = (request: IncomingMessage, response: ServerResponse) => handler(request, response, admin);
    return options.tls
      ? createHttpsServer({ cert: options.tls.cert, key: options.tls.key }, onRequest)
      : createServer(onRequest);
  };
  const listen = (server: HttpServer | HttpsServer, port: number, host: string): Promise<void> =>
    new Promise((resolve, reject) => {
      server.once("error", reject);
      server.listen(port, host, () => {
        server.off("error", reject);
        resolve();
      });
    });
  /**
   * The sockets each listener accepted, so a shutdown can end them rather than wait for them.
   *
   * `server.close()` waits for every connection to finish, and `closeIdleConnections()` only reaches
   * the ones between requests. A connection that sent headers and then stalled is neither idle nor
   * finished, so it holds the close callback open for as long as the client keeps it: that is how a
   * keep-alive socket on an unauthenticated route becomes a shutdown that never completes.
   */
  const accepted = new WeakMap<HttpServer | HttpsServer, Set<net.Socket>>();
  const trackAccepted = (server: HttpServer | HttpsServer): void => {
    const sockets = new Set<net.Socket>();
    accepted.set(server, sockets);
    server.on("connection", (socket: net.Socket) => {
      sockets.add(socket);
      socket.once("close", () => sockets.delete(socket));
    });
  };
  const stopListening = (server: HttpServer | HttpsServer): Promise<void> => {
    const sockets = accepted.get(server);
    const closed = new Promise<void>((resolve) => server.close(() => resolve()));
    server.closeIdleConnections?.();
    // End what was accepted, then await the callback: both, not one or the other. A straggler still
    // running is dropped here, which is what the timeout path already did for a request that
    // outlived the deadline.
    if (sockets !== undefined) {
      for (const socket of sockets) socket.destroy();
      sockets.clear();
    }
    return closed;
  };
  let draining = false;
  let adminServer: HttpServer | HttpsServer | undefined;
  let server: HttpServer | HttpsServer;
  try {
    await startReplicaRefresh();
    server = makeServer(false);
    trackAccepted(server);
    if (adminPort !== undefined) {
      adminServer = makeServer(true);
      trackAccepted(adminServer);
      await listen(adminServer, adminPort, "127.0.0.1");
    }
    await listen(server, options.port ?? 8080, options.host ?? "127.0.0.1");
  } catch (error) {
    if (replicaTimer !== null) clearInterval(replicaTimer);
    if (adminServer?.listening) await stopListening(adminServer);
    if (replicaRefresh !== null) await replicaRefresh;
    throw error;
  }
  const adminAddress = adminServer?.address();
  const adminUrl = adminAddress && typeof adminAddress === "object"
    ? `${options.tls ? "https" : "http"}://127.0.0.1:${adminAddress.port}`
    : undefined;

  const address = server.address();
  const port = typeof address === "object" && address ? address.port : (options.port ?? 8080);
  if (!publicBaseUrl) {
    publicBaseUrl = options.publicBaseUrl ?? `${options.tls ? "https" : "http"}://127.0.0.1:${port}`;
  }
  publicBaseUrl = publicBaseUrl.replace(/\/+$/, "");
  listenersReady = true;

  return {
    url: publicBaseUrl,
    bound: { host: typeof address === "object" && address ? address.address : (options.host ?? "127.0.0.1"), port },
    ...(adminUrl !== undefined ? { adminUrl } : {}),
    registryDid: store.registryDid,
    listId: listId(),
    trustListId: trustListId(),
    store,
    logWork,
    get draining() {
      return draining;
    },
    close: async (closeOptions?: { timeoutMs?: number; delayMs?: number }) => {
      // Draining is announced before the listener closes, and the delay is what makes the
      // announcement usable: for that window the port still answers, so a load balancer polling
      // `/ready` sees 503 and stops routing here. Without it the socket is gone the instant the
      // signal lands and nobody can read the refusal.
      draining = true;
      if (replicaTimer !== null) {
        clearInterval(replicaTimer);
        replicaTimer = null;
      }
      const delayMs = closeOptions?.delayMs ?? 0;
      if (delayMs > 0) await new Promise<void>((resolve) => setTimeout(resolve, delayMs).unref());
      // Finish a refresh already in flight while the lock is held, so a fork detected during
      // shutdown is persisted before a local promotion can start.
      const closed = Promise.all([stopListening(server), ...(adminServer ? [stopListening(adminServer)] : []), replicaRefresh])
        .then(() => serveLock.release());
      const timeoutMs = closeOptions?.timeoutMs;
      if (timeoutMs === undefined) {
        await closed;
        return;
      }
      await Promise.race([
        closed,
        new Promise<void>((resolve) => setTimeout(resolve, timeoutMs).unref()),
      ]);
    },
  };
}

/** Where this registry looks for registries it does not host itself. */
export interface OnlineFederationOptions {
  /** The registries this verifier trusts directly. For the registry itself, that is itself. */
  anchors: RegistryEndpoint[];
  /**
   * The whole federated verification's deadline, in milliseconds. Unset uses the verifier's default.
   *
   * A passport homed elsewhere makes this registry send requests, and a registry that accepts a socket and never
   * answers must not be able to hold this one's worker for a per-hop timeout per hop. (SECURITY: F8)
   */
  deadlineMs?: number;
  /**
   * The registries this one publishes in its own trust list. Their equivocation evidence counts
   * here: a registry that accepts a peer's registrations also accepts its log (SECURITY-REVIEW-2 1).
   */
  trustedRegistries?: string[];
  maxChainDepth?: number;
  /** Kept across verifications to catch a registry rolling its trust list back. */
  seenSerials?: Map<string, number>;
  /** Certificate authorities to trust for the other registries' TLS. */
  ca?: string | string[];
  /** Refuse a registry endpoint that is not HTTPS. */
  requireHttps?: boolean;
}

export interface OnlineVerdict {
  valid: boolean;
  offline: VerifyResult;
  registry: {
    subject_registered: boolean;
    /** Somebody else has claimed this DID and been refused: the record is disputed. */
    subject_contested: boolean;
    subject_revoked: boolean;
    subject_deactivated: boolean;
    /** Whether this registry holds a binding for the subject's passport at all. */
    subject_bound: boolean;
    /** Whether the passport presented is the one registered, not merely one from that DID. */
    credentials_match: boolean;
    /** The registry that speaks for this DID: this one, or the one its passport names. */
    home_registry: string;
    issuers: {
      did: string;
      registered: boolean;
      revoked: boolean;
      role: IssuerRole | null;
      /** unknown, known (on file), attested (vouched for), or accepted (vouched by a party the verifier's list names). */
      level?: IssuerLevel;
      attested_by?: string[];
    }[];
    unknown_issuers: string[];
    cards_added: string[];
    /** Every issuer of a strong layer is attested by someone. Strong is bound to this. */
    attested?: boolean;
    /** Every issuer of a strong layer is attested by a party on the verifier's own list. Reported apart from `strong`. */
    accepted?: boolean;
  };
  /** What this registry did with the equivocation evidence it was handed. */
  evidence: { checked: number; refused: boolean; checks: CheckResult[] };
  /**
   * Present when the passport is homed at another registry: the chain this registry walked,
   * and every check it made. Null for a passport this registry hosts itself.
   */
  federation: {
    home_registry: string | null;
    home_url: string | null;
    chain: string[];
    checks: CheckResult[];
    errors: string[];
  } | null;
}

/**
 * Online verification: everything `verifyPassport` does, plus the two things only a registry
 * can add — the issuer cards the presenter did not ship, and whether the parties are known
 * here — and, when the passport is homed at another registry, the federation checks that
 * decide whether that registry is acceptable here.
 */
/**
 * The binding this registry issues for one of its own DIDs, or null when it holds no record for it.
 *
 * One implementation for the endpoint that publishes it and for the verification that checks it, so a registry
 * verifying its own passport reads exactly the bytes it would serve to anyone else. (SECURITY: F1, F5)
 */
async function bindingForRecord(
  store: RegistryBackend,
  did: string,
  statusList: string,
  now: Date = new Date(),
): Promise<string | null> {
  const record = store.get(did);
  if (record === null) return null;
  const verificationKey = (decodeLayerCredential(record.c1_credential).layer as C1CoreIdentity).cryptographic_keys
    .verification_key.public_key_multibase;
  const keyId =
    (record.did_document.verificationMethod ?? []).find((method) => method.publicKeyMultibase === verificationKey)?.id ??
    `${did}#${verificationKey}`;
  const binding = await issueRegistryBinding({
    registryDid: store.registryDid,
    registryKey: store.identity.keys.assertion,
    did,
    verificationKeyMultibase: verificationKey,
    verificationKeyId: keyId,
    statusIndex: record.status_list_index,
    statusList,
    now,
    expiresAt: new Date(now.getTime() + 90 * 86400 * 1000),
  });
  return binding.compact;
}

export async function verifyOnline(
  store: RegistryBackend,
  fetcher: StatusListFetcher,
  passport: PassportEnvelope,
  now: Date,
  registryCard?: string,
  policy: {
    maxStatusListAgeSeconds?: number;
    equivocationProofs?: EquivocationProof[];
    /**
     * The highest status-list serial this registry has seen from each issuer. One map per server,
     * reused across requests: a replay is only detectable against what was seen before, so a map
     * built per request would detect nothing.
     */
    seenStatusListSerials?: Map<string, number>;
    /**
     * The attesting parties this verifier accepts, from its own configuration. There is no global
     * root. Empty means nothing is `accepted`, whatever has been vouched for.
     */
    acceptedAttesters?: string[];
    /** The registries whose status lists this registry will check a home-less passport against. */
    knownRegistries?: string[];
    /**
     * Whether this verdict is expected to have a checkable registry binding. True for `/verify` and the UI; false
     * only for the admission path, which calls `verifyPassport` directly rather than through here.
     */
    expectRegistryBinding?: boolean;
    /** The status list this registry publishes, so a binding it issues itself names the right one. */
    statusListId?: string;
  } = {},
  federation?: OnlineFederationOptions,
): Promise<OnlineVerdict> {
  const home = passport.passport_meta?.issuing_registry ?? null;

  // The cheap check comes first. C1 and the layers are local work; the federated walk is outbound requests, and a
  // passport that does not verify must not buy one. Without this, an unauthenticated caller spends a registry's
  // outbound requests with a body that was never going to pass, and the walk - not the passport - is the expensive
  // part. (SECURITY: F8)
  // The gate is structural: signatures, hashes, shapes and dates, with the passport's own cards trusted and every
  // layer allowed to be self-issued. Issuer trust is exactly what the walk would change, so a gate that judged it
  // would refuse a passport for a fact the walk has not been allowed to establish yet. What it still refuses is a
  // body whose credentials do not verify at all, which is what an unauthenticated caller sends.
  //
  // What it therefore does not refuse is a forged passport that is consistent with itself: a DID nobody registered,
  // seven layers signed by the passport's own keys, and no check failing. That is by construction - structure is all
  // this gate judges - so the cost an attacker can buy here is one walk and one verification slot, bounded by the
  // verification's deadline and by the work budget on `/verify`, and the answer it gets is a verdict about the
  // passport's shape, not about who the subject is. (SECURITY: F8)
  // What this registry can say about a binding without asking anyone: its own key, from its own card, and the
  // binding it issues itself for a DID it holds. A passport homed here is checked against both, so `/verify` stops
  // reporting "binding skipped" for the one registry that can actually answer. (SECURITY: F1, F5)
  const bindingOptions = {
    ...(registryCard !== undefined
      ? { registryBindingKeysFromCard: true, registryCards: { [store.registryDid]: registryCard } }
      : {}),
    registryBindingFetcher: async (input: { did: string; homeRegistry: string }): Promise<string | null> =>
      input.homeRegistry === store.registryDid && policy.statusListId !== undefined
        ? bindingForRecord(store, input.did, policy.statusListId, now)
        : null,
    ...(policy.expectRegistryBinding !== undefined ? { expectRegistryBinding: policy.expectRegistryBinding } : {}),
  };
  const cheapGate = await verifyPassport(passport, {
    ...bindingOptions,
    now,
    // The status lists are part of what a passport's credentials say, and a list this registry can read is read:
    // leaving the fetcher out would refuse a credential for a list nobody tried to reach.
    statusLists: fetcher,
    knownRegistries: policy.knownRegistries ?? [store.registryDid],
    ...(policy.maxStatusListAgeSeconds !== undefined ? { maxStatusListAgeSeconds: policy.maxStatusListAgeSeconds } : {}),
    ...(policy.seenStatusListSerials ? { seenListSerials: policy.seenStatusListSerials } : {}),
    trustedCards: { ...(passport.issuers ?? {}) },
    trustedCardSource: "own-list" as const,
    allowSelfIssuedLayers: [
      "C1_core_identity",
      "C2_technical_qualifications",
      "C3_security_record",
      "C4_economic_reputation",
      "C5_affiliations",
      "C6_scientific_record",
      "C7_live_operational",
    ],
  });

  // What the walk established, when one ran: the binding it checked is carried into the offline verdict below.
  let walkedFederated: FederatedVerifyResult | null = null;
  // A passport homed somewhere else is not this registry's to judge on its own records. Either
  // its home is reachable through a trust list this registry accepts, or it does not pass.
  if (home !== null && home !== store.registryDid) {
    // A list this gate could not reach is not a structural failure: the walk is where a list's origin becomes
    // reachable, so judging it here would refuse the passport for the thing the walk exists to establish. What the
    // gate refuses is a credential whose signature, hash, shape or dates do not hold.
    const structuralFailure =
      // `layer-credentials` is a roll-up of the per-layer checks below it, so it is not counted twice: a credential
      // that fails only because its status list was unreachable is not a structural failure.
      cheapGate.checks.some(
        (check) =>
          check.status === "fail" &&
          check.id !== "status-lists" &&
          check.id !== "revocation" &&
          check.id !== "layer-credentials",
      ) ||
      cheapGate.layers.some(
        (layer) => layer.present && layer.checks.some((check) => check.status === "fail" && check.id !== "status-list"),
      );
    if (structuralFailure) {
      return {
        valid: false,
        evidence: { checked: 0, refused: false, checks: [] },
        offline: cheapGate,
        registry: {
          subject_registered: false,
          subject_contested: false,
          subject_revoked: false,
          subject_deactivated: false,
          subject_bound: false,
          credentials_match: false,
          home_registry: home,
          issuers: [],
          unknown_issuers: [],
          cards_added: [],
        },
        federation: {
          home_registry: home,
          home_url: null,
          chain: [],
          checks: [{ id: "offline", status: "fail", detail: cheapGate.errors.join("; ") || "the passport does not verify" }],
          errors: cheapGate.errors.length > 0 ? cheapGate.errors : ["the passport does not verify"],
        },
      };
    }
    if (!federation) {
      return {
        valid: false,
        evidence: { checked: 0, refused: false, checks: [] },
        offline: cheapGate,
        registry: {
          subject_registered: false,
          subject_contested: false,
          subject_revoked: false,
          subject_deactivated: false,
          subject_bound: false,
          credentials_match: false,
          home_registry: home,
          issuers: [],
          unknown_issuers: [],
          cards_added: [],
        },
        federation: {
          home_registry: home,
          home_url: null,
          chain: [],
          checks: [
            {
              id: "registry-chain",
              status: "fail",
              detail: `${home} speaks for this DID, and this registry was given no registries to trust, so it cannot reach it`,
            },
          ],
          errors: [`${home} speaks for this DID, and this registry was given no registries to trust`],
        },
      };
    }

    // A status list is fetched from the registries this walk reaches, and from nowhere else: the
    // set is filled in as the chain is walked, so the URL a passport names is never trusted on
    // its own (SECURITY-REVIEW 7).
    const statusListOrigins = new Set<string>();
    const federated: FederatedVerifyResult = await verifyFederatedPassport(passport, {
      statusListOrigins,
      ...(federation.deadlineMs !== undefined ? { deadlineMs: federation.deadlineMs } : {}),
      anchors: federation.anchors,
      ...(federation.maxChainDepth !== undefined ? { maxChainDepth: federation.maxChainDepth } : {}),
      seenSerials: federation.seenSerials ?? seenSerials,
      ...(federation.ca !== undefined ? { ca: federation.ca } : {}),
      ...(federation.requireHttps ? { requireHttps: true } : {}),
      ...(policy.equivocationProofs ? { equivocationProofs: policy.equivocationProofs } : {}),
      // A proof only counts from a registry this verifier accepts: its anchors, and the chain it
      // walked. Anything else is a stranger's own log (SECURITY-REVIEW-2 1).
      trustedRegistries: new Set([
        store.registryDid,
        ...federation.anchors.map((anchor) => anchor.did),
        ...(federation.trustedRegistries ?? []),
      ]),
      now,
      // This registry's own list is answered in process; a list published by the passport's
      // home registry is fetched over HTTP, which is the only way it can be reached.
      statusLists: new ChainStatusListFetcher([
        fetcher,
        new HttpStatusListFetcher({
          allowOrigins: statusListOrigins,
          ...(federation.ca !== undefined ? { ca: federation.ca } : {}),
        }),
      ]),
      ...(policy.maxStatusListAgeSeconds !== undefined
        ? { maxStatusListAgeSeconds: policy.maxStatusListAgeSeconds }
        : {}),
    });
    walkedFederated = federated;

    // "Every issuer is known" is half of online verification (SPEC 14.3), and the federated path
    // used to skip it: a passport its own home refuses was accepted through a trust list
    // (SECURITY-REVIEW-2 3). Ask the home registry which of these issuers it holds.
    const issuerDids = federated.offline.layers
      .filter((layer) => layer.present && typeof layer.issuer === "string")
      .map((layer) => layer.issuer as string)
      .filter((did, index, all) => all.indexOf(did) === index && did !== federated.offline.subject?.did);
    let unknownIssuers: string[] = [];
    let issuerRecords: {
      did: string;
      registered: boolean;
      revoked: boolean;
      role: IssuerRole | null;
    }[] = [];
    if (federated.home_url !== null) {
      try {
        const listed = await httpRequest(`${federated.home_url.replace(/\/+$/, "")}/registry`, {
          accept: "application/json",
          ...(federation.ca !== undefined ? { ca: federation.ca } : {}),
        });
        const records = listed.status === 200 ? (JSON.parse(listed.body) as { did?: unknown; revoked?: unknown; issuer_role?: unknown }[]) : [];
        const known = new Map(records.map((record) => [String(record.did), record]));
        issuerRecords = issuerDids.map((did) => {
          const record = known.get(did);
          return {
            did,
            registered: record !== undefined,
            revoked: record?.revoked === true,
            role: typeof record?.issuer_role === "string" ? (record.issuer_role as IssuerRole) : null,
          };
        });
        unknownIssuers = issuerRecords.filter((entry) => !entry.registered).map((entry) => entry.did);
      } catch (error) {
        unknownIssuers = issuerDids;
        void error;
      }
    }

    return {
      valid: federated.valid && unknownIssuers.length === 0 && !issuerRecords.some((entry) => entry.revoked),
      evidence: {
        checked: federated.evidence.checked,
        refused: federated.evidence.refused,
        checks: federated.checks.filter((check) => check.id === "equivocation"),
      },
      offline: federated.offline,
      registry: {
        subject_registered: federated.registry?.subject_registered_at_home ?? false,
        // The home registry is the one that can know: a contest is a fact about its record.
        subject_contested: federated.registry?.contested ?? false,
        subject_revoked: federated.registry?.revoked ?? false,
        subject_deactivated: federated.registry?.deactivated ?? false,
        subject_bound: federated.registry !== null,
        credentials_match: federated.registry?.credentials_match ?? false,
        home_registry: federated.home_registry ?? home,
        issuers: issuerRecords,
        unknown_issuers: [],
        cards_added: [],
      },
      federation: {
        home_registry: federated.home_registry,
        home_url: federated.home_url,
        chain: federated.chain,
        checks: federated.checks,
        errors: federated.errors,
      },
    };
  }

  const book = vouchBook(store);
  const attestedSet = book.attestedSubjects();
  const acceptedAttesters = new Set(policy.acceptedAttesters ?? []);
  const { enriched, cardsAdded } = enrichWithKnownCards(store, passport, registryCard);
  // The cards this registry holds are trusted input: they came from a record, not from the
  // passport, so a layer one of them attests can be worth "role-attested" here.
  // A card the registry itself holds is trusted input, and it stays trusted whether the passport
  // carried it or the registry added it. Keying this on `cardsAdded` alone made shipping a genuine
  // issuer card cost the presenter its standing: the passport that stripped its issuers got the
  // card added back by the registry and came out strong, while the honest one stayed weak
  // (SECURITY-REVIEW-ECONOMIC 4).
  // These cards come from this registry's own records, which is a source the verifier chose:
  // the caller did not supply them and the passport did not ship them.
  const trustedCards: Record<string, string> = {};
  const presentedIssuers = enriched.issuers ?? {};
  for (const issuer of new Set([...cardsAdded, ...Object.keys(presentedIssuers)])) {
    const record = store.get(issuer);
    if (!record) continue;
    // A registered DID's card is only trusted when it is the card the registry recorded. A
    // different card under the same DID is the presenter's own claim and stays untrusted.
    const presented = presentedIssuers[issuer];
    if (presented !== undefined && presented !== record.c1_credential) continue;
    trustedCards[issuer] = record.c1_credential;
  }
  if (registryCard) trustedCards[store.registryDid] = registryCard;

  // What this registry registered each of those DIDs as, signed with its own key: the same JWS it
  // serves with the card. A card names a key, and a layer's role is worth what this says it is -
  // without it the layer is `self-claimed-role`, however the issuer described itself.
  const roleAttestations: Record<string, { attestation: string; registryCard: string }> = {};
  // A read-only replica holds no signing identity, so it cannot attest anything: it publishes the
  // cards it replicates and leaves the roles to the registry that issued them, which is the registry
  // a verifier would fetch the attestation from anyway.
  let attestingIdentity: AgentIdentity | null = null;
  try {
    attestingIdentity = store.identity;
  } catch {
    attestingIdentity = null;
  }
  if (registryCard !== undefined && attestingIdentity !== null) {
    for (const did of Object.keys(trustedCards)) {
      const record = did === store.registryDid ? null : store.get(did);
      if (record === null) continue;
      roleAttestations[did] = {
        attestation: await issueRegistryAttestation({
          registryDid: store.registryDid,
          registryKey: store.identity.keys.verification,
          did,
          kind: record.kind,
          issuerRole: record.issuer_role,
          now,
        }),
        registryCard,
      };
    }
  }

  // What the federated walk already established about the binding, sealed so the verdict can tell whether it is
  // about this passport. The walk held the home registry's card and fetched the statement from it, so asking again
  // here would be the same question twice - and, for a home this registry does not hold, the only way to answer it.
  const walkedBinding =
    home !== null && home !== store.registryDid
      ? (() => {
          const walked = walkedFederated as FederatedVerifyResult | null;
          const check = walked?.offline.checks.find((entry: { id: string }) => entry.id === "registry-binding");
          if (check === undefined || check.status === "skipped") return undefined;
          const subjectC1 = (() => {
            try {
              return decodeLayerCredential(enriched.credentials.C1_core_identity as string).layer as C1CoreIdentity;
            } catch {
              return null;
            }
          })();
          const key = subjectC1?.cryptographic_keys?.verification_key?.public_key_multibase;
          if (typeof key !== "string") return undefined;
          // The index and the list are the passport's own credential status, read the same way the check reads them.
          const status = (enriched as { credentialStatus?: { statusListIndex?: string; statusListCredential?: string } })
            .credentialStatus;
          const rawIndex = status?.statusListIndex;
          const parsedIndex = typeof rawIndex === "string" && /^\d+$/.test(rawIndex) ? Number(rawIndex) : undefined;
          return {
            did: typeof subjectC1?.did === "string" ? subjectC1.did : "",
            verification_key_multibase: key,
            ...(parsedIndex !== undefined && Number.isSafeInteger(parsedIndex) ? { status_index: parsedIndex } : {}),
            ...(typeof status?.statusListCredential === "string" ? { status_list: status.statusListCredential } : {}),
            registry_did: home,
            key_source: "walk" as const,
            checked_at: now.toISOString(),
            status: check.status === "pass" ? ("pass" as const) : ("fail" as const),
            detail: check.detail,
          };
        })()
      : undefined;
  const offlineFinal = await verifyPassport(enriched, {
    ...bindingOptions,
    ...(walkedBinding !== undefined ? { registryBindingEvidence: walkedBinding } : {}),
    trustedCards,
    trustedCardSource: "registry-record" as const,
    ...(Object.keys(roleAttestations).length > 0 ? { roleAttestations } : {}),
    statusLists: fetcher,
    now,
    knownRegistries: policy.knownRegistries ?? [store.registryDid],
    ...(policy.maxStatusListAgeSeconds !== undefined
      ? { maxStatusListAgeSeconds: policy.maxStatusListAgeSeconds }
      : {}),
    ...(policy.seenStatusListSerials ? { seenListSerials: policy.seenStatusListSerials } : {}),
    attestedIssuers: attestedSet,
  });
  const subjectDid = offlineFinal.subject?.did ?? "";
  // The subject's own card is resolved from C1, so it is not a card the registry supplied.
  const added = cardsAdded.filter((did) => did !== subjectDid);
  const subjectRecord = subjectDid ? store.get(subjectDid) : null;
  // The registry verifies the passport it was given. `passport_hash` cannot tell two
  // passports from one DID apart, because it is derived from the payloads; the credentials
  // hash can.
  const subjectContested =
    subjectDid !== "" && store.logEntries().some((entry) => entry.type === "contest" && entry.did === subjectDid);
  const subjectBound = typeof subjectRecord?.credentials_hash === "string" && subjectRecord.credentials_hash !== "";
  const credentialsMatch = subjectBound && subjectRecord?.credentials_hash === credentialsHash(passport);

  const issuers = offlineFinal.layers
    .filter((layer) => layer.present && typeof layer.issuer === "string")
    .map((layer) => layer.issuer as string)
    .filter((did, index, all) => all.indexOf(did) === index)
    .map((did) => {
      const record = store.get(did);
      const attestedBy = book.attestersOf(did);
      return {
        did,
        registered: record !== null,
        revoked: record?.revoked ?? false,
        role: record?.issuer_role ?? null,
        level: levelOf(record !== null, attestedBy, acceptedAttesters),
        attested_by: attestedBy,
      };
    });
  const strongIssuers = new Set(
    offlineFinal.layers
      .filter((layer) => layer.present && typeof layer.issuer === "string" && (STRONG_LAYERS as readonly string[]).includes(layer.layer))
      .map((layer) => layer.issuer as string),
  );
  const strongLevels = issuers.filter((entry) => strongIssuers.has(entry.did));

  // A passport this registry hosts can still be equivocated elsewhere, so the evidence is
  // checked here too rather than only on the federated path.
  const evidence = await checkEquivocationEvidence({
    subjectDid,
    proofs: policy.equivocationProofs ?? [],
    // This registry holds the DID's card when the DID is homed here, which is the case it can judge.
    // A claim against a DID homed elsewhere is not evidence this registry is in a position to weigh.
    // The card this registry holds for the DID, which is the only one it can weigh a claim against.
    didCardFor: async () => store.get(subjectDid)?.c1_credential ?? null,
    trustedRegistries: new Set([
      store.registryDid,
      ...((federation?.anchors ?? []).map((anchor) => anchor.did) as string[]),
      ...(federation?.trustedRegistries ?? []),
    ]),
    ...(federation?.ca !== undefined ? { ca: federation.ca } : {}),
    now,
  });

  const unknown = issuers.filter((issuer) => !issuer.registered).map((issuer) => issuer.did);
  // A contest does NOT make a passport invalid: anyone can file one by attempting a registration
  // with a key the record does not hold, so treating it as a refusal would hand every stranger a
  // denial of service (SECURITY-REVIEW-2 5, and the same lesson as its finding 1). It is reported,
  // and the operator decides.
  const valid =
    offlineFinal.valid &&
    !evidence.refused &&
    subjectRecord !== null &&
    !subjectRecord.revoked &&
    !subjectRecord.deactivated &&
    credentialsMatch &&
    unknown.length === 0 &&
    !issuers.some((issuer) => issuer.revoked);

  return {
    valid,
    evidence: {
      checked: policy.equivocationProofs?.length ?? 0,
      refused: evidence.refused,
      checks: evidence.checks,
    },
    // The enriched verdict: the same passport with the cards this registry knows filled in, which is the offline
    // check that matches what the registry actually did. The cheap pre-check above stays a gate, not the answer.
    offline: offlineFinal,
    registry: {
      subject_registered: subjectRecord !== null,
      subject_contested: subjectContested,
      subject_revoked: subjectRecord?.revoked ?? false,
      subject_deactivated: subjectRecord?.deactivated ?? false,
      subject_bound: subjectBound,
      credentials_match: credentialsMatch,
      home_registry: subjectRecord?.home_registry || store.registryDid,
      issuers,
      unknown_issuers: unknown,
      cards_added: added,
      attested: strongLevels.length > 0 && strongLevels.every((entry) => entry.level === "attested" || entry.level === "accepted"),
      accepted: strongLevels.length > 0 && strongLevels.every((entry) => entry.level === "accepted"),
    },
    federation: null,
  };
}

/**
 * A small client, so the CLI and the tests do not each grow their own request code.
 *
 * It goes through the same transport as everything else, which is what lets it talk to a
 * registry whose TLS certificate is signed by a private authority: pass `ca`.
 */
/** What a prover is given, and what it returns: the proof bytes, base64. */
export interface PupProverInput {
  entropy: Uint8Array;
  /** The salt as the field element the commitment is built from: `fieldOfBytes` of the salt bytes, or zero. */
  saltField: string;
  deviceKeyHash: string;
  did: string;
  commitment: string;
  nullifier: string;
  register: { root: string; size: number; left: AbsenceProof["left"]; right: AbsenceProof["right"] };
}
export type PupProver = (input: PupProverInput) => Promise<{ proof: string }>;

/**
 * The prover this process uses when a client was not given one. `zk/src/pup-prover.ts` is the implementation that
 * ships here, and a program that registers agents installs it once. Null means none, and a client with none refuses
 * to build a registration rather than sending a proof it cannot make.
 */
let defaultPupProver: PupProver | null = null;

/**
 * The one switch that puts a stand-in prover and verifier in place, and the guard that keeps it out of production.
 *
 * The suite registers agents in hundreds of places, and a real proof costs about five seconds: proving every one
 * would turn a six-minute suite into hours. `SESHAT_TEST_PUP=1` installs a prover that returns a proof-shaped
 * string and a verifier that accepts exactly that string, which is enough to exercise the plumbing and nothing
 * else - so it is refused outright in production, and the tests that matter for the binding use the real pair.
 */
/**
 * What an operator can do about a store with no register, said once so the three routes that refuse agree.
 *
 * There is no upgrade: the register holds the commitments of agents admitted, and a store written before it kept one
 * did not record them, so no command can invent them without the agents' own secrets. Naming a command that does not
 * exist would send an operator looking for it (R-063, aggressive review: N3).
 */
const NO_REGISTER_ROUTE =
  "a store that admitted agents before it kept a register cannot be given one afterwards, because nothing recorded which sources those agents used: start a registry on a fresh directory (`seshat registry serve --dir <new dir>`) and have agents register there, and until then this store admits nobody";

let standInWarned = false;

function testStandInAllowed(): boolean {
  // Two switches, not one: `SESHAT_TEST_PUP=1` alone is a typo away from a registry that admits agents on a proof
  // nothing checked, so it needs a second, explicit acknowledgement that this process is a test (N6).
  const allowed = process.env.SESHAT_TEST_PUP === "1" && process.env.SESHAT_TEST_PUP_ACKNOWLEDGED === "yes" && process.env.NODE_ENV !== "production";
  if (allowed && !standInWarned) {
    standInWarned = true;
    process.stderr.write(
      `${JSON.stringify({
        ts: new Date().toISOString(),
        level: "warn",
        msg: "pup-stand-in-in-use",
        detail:
          "this process is verifying and proving registrations with a stand-in: a proof it accepts is not a proof, and this must never be how a registry that holds real identities runs",
      })}\n`,
    );
  }
  return allowed;
}

/** The stand-in prover: the right shape, no proof. Only reachable through `testStandInAllowed()`. */
export const testStandInProver: PupProver = async () => ({ proof: Buffer.from("fixture-proof").toString("base64") });

/** The stand-in verifier, on the same terms. */
export const testStandInPupVerifier: PupProofVerifier = async ({ proof, publicInputs }) =>
  publicInputs.length === 7 && Buffer.from(proof).toString("utf8") === "fixture-proof";

export function setPupProver(prover: PupProver | null, options: { fixture?: boolean } = {}): void {
  // A stand-in prover makes a proof-shaped string that no verifier checks. Installing one in a production process
  // would mean every registration it builds is refused by a real registry, or worse, accepted by one that is not
  // checking: it is a test seam, and it says so.
  if (options.fixture === true && process.env.NODE_ENV === "production") {
    throw new PassportError(
      "a stand-in prover is for tests: a production client installs the zk package's `provePupAbsence`, which makes a proof a registry can check",
    );
  }
  defaultPupProver = prover;
}

/**
 * How long a client waits for a registration when it was given no deadline of its own.
 *
 * The registry verifies a proof of unique possession on every first registration (R-063), and that is seconds, not
 * milliseconds: measured at 0.92-0.94 s on a quiet machine and longer inside a container on a loaded runner. The
 * five-second default that suits every other call would report a healthy registry as unreachable, which is what the
 * deployment's own proof did on CI. A client constructed with `timeoutMs` keeps its own number: this is a default,
 * not an override.
 */
export const REGISTRATION_TIMEOUT_MS = 60_000;

export class RegistryClient {
  constructor(
    private readonly baseUrl: string,
    private readonly options: { ca?: string | string[]; timeoutMs?: number; pupProver?: PupProver } = {},
  ) {}

  private cachedRegistryDid: string | null = null;

  private async call(
    method: string,
    path: string,
    body?: unknown,
    token?: string,
    /** A deadline for this call, when it is one the registry answers slowly by nature. */
    timeoutMs?: number,
  ): Promise<{ status: number; body: unknown }> {
    const response = await httpRequest(`${this.baseUrl}${path}`, {
      method,
      accept: "application/json",
      ...(this.options.ca !== undefined ? { ca: this.options.ca } : {}),
      ...(timeoutMs ?? this.options.timeoutMs) !== undefined ? { timeoutMs: (timeoutMs ?? this.options.timeoutMs) as number } : {},
      ...(body === undefined ? {} : { headers: { "content-type": "application/json" }, body: JSON.stringify(body) }),
      ...(token
        ? {
            headers: {
              ...(body === undefined ? {} : { "content-type": "application/json" }),
              // A signed request carries its own scheme; the admin token is a bearer token.
              authorization: token.startsWith("Seshat-Sig ") ? token : `Bearer ${token}`,
            },
          }
        : {}),
    });
    let parsed: unknown = response.body;
    try {
      parsed = JSON.parse(response.body) as unknown;
    } catch {
      // leave as text
    }
    return { status: response.status, body: parsed };
  }

  async health(): Promise<Record<string, unknown>> {
    return (await this.call("GET", "/health")).body as Record<string, unknown>;
  }

  /**
   * The DID of the registry at this URL, read from its card.
   *
   * A registration proof names the registry it is for, so a client that signs one has to know which
   * registry it is talking to: a statement naming no home authorises nothing, because a copy of it
   * says as much about one registry as another (eleventh pass).
   */
  /**
   * The registry's own card for a DID it holds, in the shape `--trusted-cards` reads.
   *
   * A verifier that has only a passport cannot check a layer whose issuer it holds no card for, and the card is
   * the issuer's own C1 which this registry serves. Refusing a response about another DID is the point: a
   * registry answers for the DIDs it holds and for no others.
   */
  async card(did: string): Promise<{ did: string; c1_credential: string; attestation?: string }> {
    const answer = await this.call("GET", `/card/${encodeURIComponent(did)}`);
    if (answer.status !== 200) {
      throw new PassportError(
        `this registry does not serve a card for ${did}: ${answer.status} ${JSON.stringify(answer.body)}`,
        ["a registry answers for the DIDs registered with it; the card has to come from the one that holds this DID"],
      );
    }
    const body = answer.body as { did?: unknown; c1_credential?: unknown };
    if (body.did !== did || typeof body.c1_credential !== "string") {
      throw new PassportError(
        `the registry answered about ${JSON.stringify(body.did)} with no card for ${did}`,
        ["a card is that DID's own C1 credential, served by the registry that holds it"],
      );
    }
    const attestation = typeof (body as { attestation?: unknown }).attestation === "string"
      ? ((body as { attestation: string }).attestation)
      : undefined;
    return { did, c1_credential: body.c1_credential, ...(attestation ? { attestation } : {}) };
  }

  /**
   * The registry's own card, `{did, c1_credential}`, as served at `GET /card`.
   *
   * A verifier needs it to check the registry's attestations: the signature on one is the registry's, and
   * the card is the artefact that names the registry's key.
   */
  async registryCard(): Promise<{ did: string; c1_credential: string }> {
    const answer = await this.call("GET", "/card");
    if (answer.status !== 200) {
      throw new PassportError(`the registry at ${this.baseUrl} answered ${answer.status} for its own card`);
    }
    const body = answer.body as { did?: unknown; c1_credential?: unknown };
    if (typeof body.did !== "string" || typeof body.c1_credential !== "string") {
      throw new PassportError(`the registry at ${this.baseUrl} served no card, so its attestations cannot be checked`);
    }
    return { did: body.did, c1_credential: body.c1_credential };
  }

  async registryDid(): Promise<string> {
    if (this.cachedRegistryDid !== null) return this.cachedRegistryDid;
    const answer = await this.call("GET", "/card");
    if (answer.status !== 200) {
      throw new PassportError(`the registry at ${this.baseUrl} answered ${answer.status} for its card, so its DID cannot be read`);
    }
    const card = answer.body as { c1_credential?: unknown };
    const c1 = typeof card.c1_credential === "string" ? card.c1_credential : null;
    if (c1 === null) {
      throw new PassportError(`the registry at ${this.baseUrl} served no card, so its DID cannot be read`);
    }
    const payload = decodeLayerCredential(c1).layer as C1CoreIdentity;
    if (typeof payload.did !== "string" || !isDidSeshat(payload.did)) {
      throw new PassportError(`the card at ${this.baseUrl} names ${String(payload.did)}, which is not a did:seshat identifier`);
    }
    this.cachedRegistryDid = payload.did;
    return payload.did;
  }

  /**
   * Register a passport.
   *
   * Registration needs a proof of possession: pass `identity` and the client signs one with the
   * DID's verification key, or pass a `possession` you signed yourself. The registry refuses a
   * registration without one, because a self-consistent passport is not an authorisation
   * (SECURITY-REVIEW §2).
   */
  async register(input: {
    passport: PassportEnvelope;
    didDocument: DidDocument;
    kind?: RegistryKind;
    issuerRole?: IssuerRole;
    identity?: AgentIdentity;
    possession?: string;
    /**
     * The proof of unique possession to send. Omitted, one is built from `identity`: the entropy the DID commits
     * to, a salt derived from the DID, and the DID's assertion key as the authenticator. R-063 makes the proof a
     * condition of registering, so a caller with no identity has to supply one.
     */
    /** The proof of unique possession this registration carries (R-063): the proof's bytes and the two public values. */
    pup?: PupProof;
    /** The instant the PUP binding is signed at. The caller's clock, so a test's registry and client agree. */
    now?: Date;
  }): Promise<{ status: number; body: Record<string, unknown> }> {
    const carried = (input.didDocument as { seshat_possession?: unknown }).seshat_possession;
    const { seshat_possession: _carriedProof, ...document } = input.didDocument as DidDocument & {
      seshat_possession?: string;
    };
    void _carriedProof;
    // The proof that came with the document was signed when the document was built, so it is the
    // one to send: signing a fresh one here would stamp a different clock than the caller's. The
    // exception is a proof that names no home: it was signed for whoever asked first, so a copy of
    // it authorises a claim at any registry, and a verifier refuses it rather than let one trusted
    // registry refuse any DID with a GET and a write (eleventh pass). With the key in hand, sign a
    // proof that names this registry instead.
    const carriedStatement = typeof carried === "string" ? statementHome(carried) : undefined;
    const possession =
      input.possession ??
      (typeof carried === "string"
        ? carried
        : input.identity
          ? await registrationPossession({
              passport: input.passport,
              identity: input.identity,
              didDocument: document,
              kind: input.kind ?? "agent",
              issuerRole: input.issuerRole ?? null,
              homeRegistry: input.passport.passport_meta.issuing_registry ?? (await this.registryDid()),
            })
          : typeof carried === "string"
            ? carried
            : undefined);
    if (possession === undefined) {
      throw new PassportError(
        "register needs a proof of possession: pass identity (the DID's keys) so one can be signed, use didDocumentForRegistration, or pass possession",
      );
    }
    // The binding is signed at the passport's own instant unless the caller names one: a registration is about a
    // passport, and the passport says when it was built. A caller on a frozen clock (a test's registry) and one on
    // the wall clock both get a binding that is dated with the object it accompanies.
    const at = input.now ?? new Date(input.passport.passport_meta.last_updated);
    const pup =
      input.pup ??
      (input.identity === undefined ? undefined : await this.pupProof(input.identity, at));
    // No local refusal when no proof could be built: the gate is the registry's, and it is fail-closed there. A
    // client that answered instead would hide the registry's own answer, and would stop a caller that is testing a
    // refusal for another reason (a forged possession, a card from another registry) from reaching the registry.
    const result = await this.call(
      "POST",
      "/register",
      {
        passport: input.passport,
        did_document: document,
        kind: input.kind ?? "agent",
        possession,
        ...(pup === undefined ? {} : { pup }),
        ...(input.issuerRole ? { issuer_role: input.issuerRole } : {}),
      },
      undefined,
      // A registration is the one request a registry answers slowly by nature: it verifies a proof of unique
      // possession, which costs about a second on a quiet machine and several on a loaded one, and a client that gave
      // up after five seconds would report a working registry as broken (the deployment's own proof failed that way
      // on a busy CI runner). A caller that named its own deadline keeps it: this is the default, not an override.
      this.options.timeoutMs ?? REGISTRATION_TIMEOUT_MS,
    );
    return { status: result.status, body: result.body as Record<string, unknown> };
  }

  /**
   * Build the proof of unique possession a registration carries (R-063).
   *
   * The entropy is the identity's own: the DID is its hash, so an agent that holds the key file holds the
   * preimage. The salt is derived from the DID under a pinned tag, so two registrations by one agent commit to the
   * same leaf rather than to two - a random salt would make the same source look like two sources to the register.
   * The authenticator is the DID's assertion key, which is a device the DID controls; a caller with a real
   * authenticator passes `pup` itself.
   */
  /**
   * Build the proof of unique possession this registration carries (R-063).
   *
   * The commitment and the nullifier are computed here, from the agent's own entropy, because they are public
   * values and cheap. The proof itself is not: it is a ZK proof about the register, and it needs the proving system,
   * which is in `zk/` and is not a dependency of this package. So the prover is a seam: `setPupProver` installs one
   * for the process, `zk/src/pup-prover.ts` is the implementation that ships with this repository, and a client
   * with no prover sends no proof rather than a proof-shaped placeholder. A registry refuses what it cannot verify,
   * which is the direction this has to fail in.
   */
  private async pupProof(identity: AgentIdentity, now: Date): Promise<PupProof | undefined> {
    const entropy = Buffer.from(identity.entropy, "base64url");
    const salt = Buffer.from(sha3_256Hex(`${PUP_SALT_TAG}:${identity.did}`), "hex");
    // The device key is the one the C1 carries, which is what the registry recomputes the hash from: the two
    // sides have to agree on which key the proof is bound to, and the registry cannot see any other.
    const deviceKey = deviceKeyHash(identity.keys.verification.publicKeyJwk as Record<string, unknown>);
    const commitment = entropyCommitment(entropy, salt, deviceKey);
    const nullifier = entropyNullifier(entropy);
    const rootAnswer = await this.call("GET", "/pup/root", undefined);
    if (rootAnswer.status !== 200) {
      throw new PassportError(
        `this registry did not answer its PUP root (${rootAnswer.status}): a registration cannot carry a proof about a register it could not read`,
      );
    }
    const proofAnswer = await this.call("GET", `/pup/proof?commitment=${commitment}`, undefined);
    // The register already holds this agent's commitment, which means this registry already holds its record: a
    // replacement of that record is not a creation and carries no proof of absence. The server decides that; the
    // client only stops asking for a proof it cannot be given.
    if (proofAnswer.status === 409) return undefined;
    if (proofAnswer.status !== 200) {
      throw new PassportError(
        `this registry answered ${proofAnswer.status} for the absence proof of ${commitment}: ${
          (proofAnswer.body as { error?: string }).error ?? "no reason given"
        }`,
      );
    }
    const prover = this.options.pupProver ?? defaultPupProver ?? (testStandInAllowed() ? testStandInProver : null);
    if (prover === null) {
      throw new PassportError(
        "this client has no prover for a proof of unique possession, so it cannot build one: install the zk package and call `setPupProver` (or pass `pupProver`) with its `provePupAbsence`",
      );
    }
    const absence = proofAnswer.body as AbsenceProof;
    const built = await prover({
      entropy,
      saltField: fieldOfBytes(salt).toString(),
      deviceKeyHash: deviceKey,
      did: identity.did,
      commitment,
      nullifier,
      register: { root: absence.root, size: absence.size, left: absence.left, right: absence.right },
    });
    return { proof: built.proof, commitment, nullifier };
  }

  async verify(
    passport: PassportEnvelope,
    options: { acceptedAttesters?: string[] } = {},
  ): Promise<Record<string, unknown>> {
    return (
      await this.call("POST", "/verify", {
        passport,
        ...(options.acceptedAttesters ? { accepted_attesters: options.acceptedAttesters } : {}),
      })
    ).body as Record<string, unknown>;
  }

  /**
   * Verify a passport and hand the registry equivocation evidence.
   *
   * The registry checks the evidence itself, against the registries' own cards, so a proof that
   * does not verify changes nothing and a proof that does refuses the passport.
   */
  async verifyWithEvidence(
    passport: PassportEnvelope,
    proofs: EquivocationProof[],
  ): Promise<Record<string, unknown>> {
    return (await this.call("POST", "/verify", { passport, equivocation_proofs: proofs })).body as Record<
      string,
      unknown
    >;
  }

  /**
   * Reserve a status-list bit for a DID.
   *
   * The reservation is a write, so it is bound to the party making it: pass `identity` and the client
   * signs the request and carries a self-signed C1, which is what the registry checks. Without it the
   * registry refuses, by design - an open reservation spends a bit of a bounded list on anyone's say.
   */
  async reserve(
    did: string,
    binding?: { identity: AgentIdentity; now?: Date },
  ): Promise<{ status: number; body: Record<string, unknown> }> {
    if (!binding) {
      // No identity: the request goes as a bare reservation, which a registry only accepts when it
      // does not require signed reservations. Passing an identity signs it, and is what a registry
      // with `requireSignedReservations` needs.
      const bare = await this.call("POST", "/status/reserve", { did });
      return { status: bare.status, body: bare.body as Record<string, unknown> };
    }
    const now = binding.now ?? new Date();
    const c1 = await reservationBindingC1({ identity: binding.identity, now });
    const body = { did, c1 };
    const authorization = await signRequest({
      method: "POST",
      path: "/status/reserve",
      query: "",
      body,
      registry: await this.registryDid(),
      iat: Math.floor(now.getTime() / 1000),
      // A nonce is a protocol value, so it comes from the CSPRNG, not from `Math.random`: two reservations in the
      // same millisecond must not be able to collide, and a predictable nonce is one an attacker can pre-compute.
      nonce: `reserve-${now.getTime()}-${randomBytes(16).toString("hex")}`,
      signerDid: binding.identity.did,
      key: binding.identity.keys.verification,
    });
    const result = await this.call("POST", "/status/reserve", body, authorization);
    return { status: result.status, body: result.body as Record<string, unknown> };
  }

  /**
   * R-059 phase two: ask the network the agent is leaving to record its intent.
   *
   * The intent is signed by the agent, so no token is needed: the source's answer is the ledger's receipt.
   */
  async recordMigrationIntent(input: { intent: string; exportCredential: string }): Promise<{ status: number; body: Record<string, unknown> }> {
    return (await this.call("POST", "/migrate/intent", {
      intent: input.intent,
      export_credential: input.exportCredential,
    })) as { status: number; body: Record<string, unknown> };
  }

  /** The receipt this registry recorded for an intent, with the card that signed it. */
  async migrationRecord(intentHash: string): Promise<{ status: number; body: Record<string, unknown> }> {
    return (await this.call("GET", `/migrate/record/${encodeURIComponent(intentHash)}`)) as {
      status: number;
      body: Record<string, unknown>;
    };
  }

  /**
   * R-059's last phase: hand a destination the package and let it run the four phases and register the agent.
   * Admin token: admitting an agent makes this registry the home that speaks for it.
   */
  async admitMigration(
    input: Omit<MigrationAdmitRequest, "source_url" | "pup"> & {
      sourceUrl: string;
      token: string;
      /** The agent's identity, so the admission can carry its proof of unique possession (R-063). */
      identity?: AgentIdentity;
      /** The proof of unique possession this admission carries: an admission is a first registration here. */
      pup?: PupProof;
      now?: Date;
    },
  ): Promise<{ status: number; body: Record<string, unknown> }> {
    const { sourceUrl, token, identity, now, ...rest } = input;
    // A migration is a first registration at the destination, so it carries the same proof a registration does:
    // the destination has never seen this agent's source, and admitting it without one would make migration the
    // way round the gate.
    const passport = rest.passport as PassportEnvelope;
    const at = now ?? new Date(passport.passport_meta.last_updated);
    const pup = input.pup ?? (identity === undefined ? undefined : await this.pupProof(identity, at));
    if (identity === undefined && input.pup === undefined) {
      throw new PassportError(
        "admitMigration needs a PUP proof (R-063): pass identity so one can be built, or pass pup with a statement, a proof and a device binding",
      );
    }
    // A registry that already holds the agent has no absence proof to give: the admission goes out without one and
    // the registry answers as it always did (409 for an agent it holds).
    // The agent's own approval, signed here rather than by the operator: the destination admits a party, and the
    // party says so.
    // A caller that brought its own approval keeps it: the client signs one only when it was given an identity and
    // the caller did not sign one itself.
    const approval =
      (rest.approval as string | undefined) ?? (identity === undefined
        ? undefined
        : await issueMigrationApproval({
            agent: {
              did: identity.did,
              keyId: `${identity.did}#${identity.keys.verification.keyId}`,
              privateKeyJwk: identity.keys.verification.privateKeyJwk as Record<string, unknown>,
            },
            subject: rest.subject as string,
            destination: (rest.destination_network as { did: string }).did,
            exportCredential: rest.export_credential as string,
            intent: rest.intent as string,
            now: at,
          }));
    // An admission verifies the same proof a registration does, so it gets the same default deadline - and the same
    // rule that a caller who named one keeps it.
    return (await this.call("POST", "/migrate/admit", { ...rest, source_url: sourceUrl, ...(pup === undefined ? {} : { pup }), ...(approval === undefined ? {} : { approval }) }, token, this.options.timeoutMs ?? REGISTRATION_TIMEOUT_MS)) as {
      status: number;
      body: Record<string, unknown>;
    };
  }

  /** Clear a reservation that never became a record. Admin token. */
  async releaseReservation(did: string, token: string): Promise<{ status: number; body: Record<string, unknown> }> {
    return (await this.call("POST", "/status/release", { did }, token)) as { status: number; body: Record<string, unknown> };
  }

  async revoke(did: string, token: string, reason?: string): Promise<{ status: number; body: unknown }> {
    return await this.call("POST", "/revoke", { did, ...(reason ? { reason } : {}) }, token);
  }

  /** Put a signed vouch (from `issueIssuerVouch`) on this registry's record. */
  async vouch(vouch: string): Promise<{ status: number; body: Record<string, unknown> }> {
    return (await this.call("POST", "/vouch", { vouch })) as { status: number; body: Record<string, unknown> };
  }

  /** The registry operator vouches for an issuer it has checked. Admin token. */
  async vouchAnchor(did: string, token: string, role?: string): Promise<{ status: number; body: Record<string, unknown> }> {
    return (await this.call("POST", "/vouch/anchor", { did, ...(role ? { role } : {}) }, token)) as {
      status: number;
      body: Record<string, unknown>;
    };
  }

  async deactivate(did: string, token: string, reason?: string): Promise<{ status: number; body: unknown }> {
    return await this.call("POST", "/deactivate", { did, ...(reason ? { reason } : {}) }, token);
  }

  /** This registry's trust list credential, exactly as it serves it. */
  async trustList(): Promise<string | null> {
    const response = await httpRequest(`${this.baseUrl}/trustlist`, {
      accept: "application/vc+jwt, text/plain, application/json",
      ...(this.options.ca !== undefined ? { ca: this.options.ca } : {}),
      ...(this.options.timeoutMs !== undefined ? { timeoutMs: this.options.timeoutMs } : {}),
    });
    if (response.status === 404) return null;
    if (response.status < 200 || response.status >= 300) {
      throw new PassportError(`${this.baseUrl}/trustlist returned ${response.status}`);
    }
    const text = response.body.trim();
    return text === "" ? null : text;
  }

  async document(did: string): Promise<DidDocument | null> {
    const id = did.slice("did:seshat:".length);
    const result = await this.call("GET", `/did/seshat/${id}`);
    return result.status === 200 ? (result.body as DidDocument) : null;
  }
}

/**
 * The `home_registry` a possession statement names, or null when it names none.
 *
 * Read, not verified: it decides only whether the client should keep a proof it was handed or sign
 * one that names this registry. The registry verifies the proof it receives.
 */
function statementHome(possession: string): string | null {
  try {
    const parts = possession.split(".");
    if (parts.length !== 3) return null;
    const statement = JSON.parse(Buffer.from(parts[1] as string, "base64url").toString("utf8")) as {
      home_registry?: unknown;
    };
    return typeof statement.home_registry === "string" ? statement.home_registry : null;
  } catch {
    return null;
  }
}

/** Build the DID document an agent registers: signed by its own assertion key. */
export async function didDocumentForRegistration(
  passport: PassportEnvelope,
  identity: AgentIdentity,
  now: Date = new Date(),
  /**
   * What the registration will say this DID is. The possession proof is signed here, so the role
   * has to be known here too: a proof that does not name the role cannot authorise one.
   */
  options?: { kind?: "agent" | "issuer"; issuerRole?: string | null },
): Promise<DidDocument> {
  const c1 = decodeLayerCredential(passport.credentials.C1_core_identity as string).layer as C1CoreIdentity;
  if (c1.did !== identity.did) {
    throw new PassportError(`the passport belongs to ${c1.did}, but the key file is for ${identity.did}`);
  }
  // The document carries the same home the passport's C1 names: registration refuses the two
  // disagreeing, and a verifier refuses a document that would resolve the DID somewhere else.
  const signedHome = (() => {
    try {
      const home = (decodeLayerCredential(passport.credentials.C1_core_identity as string).seshat as {
        home_registry?: unknown;
      }).home_registry;
      return typeof home === "string" ? home : null;
    } catch {
      return null;
    }
  })();
  const document = await didDocumentFromC1({
    c1,
    assertionKey: identity.keys.assertion,
    now,
    passportHash: passport.passport_meta.passport_hash,
    ...(signedHome ? { homeRegistry: signedHome } : {}),
  });
  // The document is signed by the DID's own key, which is also the key that authorises the
  // registration. Signing both here means a caller cannot produce one without the other, and
  // `RegistryClient.register` lifts this out of the document and sends it as `possession`.
  const possession = await registrationPossession({
    passport,
    identity,
    didDocument: document,
    kind: options?.kind ?? "agent",
    issuerRole: options?.issuerRole ?? null,
    homeRegistry: signedHome,
    now,
  });
  return { ...document, seshat_possession: possession } as DidDocument & { seshat_possession: string };
}

/**
 * How many bits a registry's status list holds, and therefore how many DIDs it can hold.
 *
 * One number, used by both sides: the list is published at this size and `reserve` refuses past
 * it, so an index can never be assigned that the list cannot carry (SECURITY-REVIEW 6).
 */
const statusListCapacity = DEFAULT_STATUS_LIST_SIZE;

/**
 * Trust-list serials this process has accepted as a verifier, so the registry's own answers notice
 * a registry rolling its trust list back - the check the CLI already does with `--seen-serials`
 * (SECURITY-REVIEW 8). Per process, and a restart forgets: stated in SPEC 14.4 rather than implied.
 */
const seenSerials = new Map<string, number>();

/** A short fingerprint, used in logs and tests. */
export function shortHash(value: string): string {
  return createHash("sha256").update(value).digest("hex").slice(0, 12);
}
