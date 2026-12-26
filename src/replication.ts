// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Replication: one writer, several read-only copies (Seshat v0.4).
 *
 * The public log is evidence, not a write-ahead log. It does not carry C1 cards, DID documents,
 * possession proofs or reservation mutations, and status-list publication moves the serial without
 * touching the log at all. A replica therefore cannot rebuild this registry's state from `/log`,
 * and a tree size is not a status-list serial. What replicates is a complete signed checkpoint:
 * records, the high-water mark, the exact signed status-list bytes, the log, and a signed tree head
 * over it, all under one signature from the registry's verification key.
 *
 * Two things this does not do, and says so in docs/REGISTRY-REPLICATION-DESIGN.md:
 *
 *   - It does not prevent a fork. A primary can sign two different checkpoints at one revision and
 *     this replica cannot tell which one another replica saw. A failed prefix comparison is
 *     evidence that something is wrong, kept for review, and it is not a repair.
 *   - It does not fence a disconnected primary. An old primary that cannot be reached keeps
 *     writing to its own store; the epoch in a new checkpoint does not reach it. The operator
 *     fences or shuts it down before promotion.
 */

import { AsyncLocalStorage } from "node:async_hooks";
import { randomUUID } from "node:crypto";
import { closeSync, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { CompactSign, compactVerify } from "jose";
import { keyIdFor, parseKeyId, publicJwkFromMultibase } from "./didseshat.js";
import { HttpError, httpRequest } from "./http.js";
import { findKey, instantOf } from "./identity.js";
import { decodeCredentialHeader, PassportError } from "./issue.js";
import { identityFromFile, signingKey, type AgentKeyFile } from "./keys.js";
import { leafHash, merkleRoot, verifyTreeHead, type LogEntry } from "./log.js";
import type { StoredSnapshot, VcAnchor } from "./l3.js";
import { acquireRegistryServeLock, type RegistryServeLock } from "./registry-lock.js";
import { verifyRegistryCard, type RegistryCard } from "./registry-card.js";
import { bitAt, decodeStatusListCredential, verifyStatusListCredential } from "./statuslist.js";
import { isDateSeconds } from "./time.js";
import type { AgentIdentity } from "./types.js";
import type { RegistryBackend, RegistryRecord } from "./registry.js";

export const CHECKPOINT_TYPE = "seshat-registry-checkpoint";
/** Where an installed checkpoint lives inside a replica's directory. */
export const CHECKPOINT_FILE = "checkpoint.jwt";
const FORK_LATCH_FILE = "replication-fork.json";
/** Epoch and revision, in the registry's own directory. Not part of the replicated state. */
export const REPLICATION_COUNTERS_FILE = "replication.json";

/** Everything a replica needs to answer the read routes. Never keys, admin tokens or config. */
export interface ReplicationState {
  registry_did: string;
  /** The registry's own C1, so a replica can answer `/card` without a key of its own. */
  registry_card: string;
  /** The next status-list index the primary would hand out: the allocation high-water mark. */
  next_index: number;
  records: RegistryRecord[];
  reservations: { did: string; index: number; reserved_at: string | null }[];
  /** The published status-list serial. Equal to the serial inside `status_list`. */
  status_list_serial: number;
  /** The exact signed status-list bytes, so a replica serves them and never re-signs. */
  status_list: string;
  /**
   * The exact signed suspension register, so a replica serves it and never re-signs (R-099, §12.59).
   * Optional because a checkpoint written before the register existed has none, and a replica serving a
   * stale one would be asserting sanctions the primary may have lifted.
   */
  suspension_register?: string;
  log: LogEntry[];
  /**
   * The credentials this registry anchors and the snapshots it holds (R-050). A replica serves what
   * the primary stored, so a reader of a replica gets the same answer about an anchor as a reader of
   * the primary, and the record is the same object rather than a second one computed here.
   */
  anchors?: VcAnchor[];
  snapshots?: StoredSnapshot[];
}

export type CheckpointSnapshot = Pick<
  ReplicationState,
  "registry_did" | "next_index" | "records" | "reservations" | "log" | "anchors" | "snapshots"
>;

export interface CheckpointPayload {
  iss: string;
  typ: typeof CHECKPOINT_TYPE;
  /** Fencing epoch: one generation of primary. A promotion advances it. */
  epoch: number;
  /** Strictly increasing within an epoch, independent of tree size and status-list serial. */
  revision: number;
  tree_size: number;
  root: string;
  /** The registry's signed tree head over the same log, so `/log/head` means the same thing here. */
  tree_head: string;
  /** Seconds since the epoch. The checkpoint is a statement about the past and does not expire. */
  iat: number;
  state: ReplicationState;
}

export interface ReplicationCounters {
  epoch: number;
  revision: number;
}

// ---------------------------------------------------------------------------
// Epoch and revision
// ---------------------------------------------------------------------------

function countersPath(dir: string): string {
  return join(dir, REPLICATION_COUNTERS_FILE);
}

/** The epoch and revision this directory has reached. Absent means a registry that never replicated. */
export function readReplicationCounters(dir: string): ReplicationCounters {
  const path = countersPath(dir);
  if (!existsSync(path)) return { epoch: 0, revision: 0 };
  const raw = JSON.parse(readFileSync(path, "utf8")) as { epoch?: unknown; revision?: unknown };
  const epoch = typeof raw.epoch === "number" && Number.isInteger(raw.epoch) && raw.epoch >= 0 ? raw.epoch : 0;
  const revision =
    typeof raw.revision === "number" && Number.isInteger(raw.revision) && raw.revision >= 0 ? raw.revision : 0;
  return { epoch, revision };
}

function writeCounters(dir: string, counters: ReplicationCounters): void {
  const path = countersPath(dir);
  const tmp = `${path}.${process.pid}.tmp`;
  writeFileSync(tmp, `${JSON.stringify(counters, null, 2)}\n`, { mode: 0o600 });
  renameSync(tmp, path);
}

/**
 * Take the next revision, so two checkpoints never carry the same number.
 *
 * A replica refuses two different checkpoints at one revision as a fork, so a primary that reused a
 * revision would make its own replicas stop. The counter is a file replaced by rename, read again
 * before it is written: one primary is one writer, and the design has no second writer to lose a
 * revision to.
 */
export function bumpReplicationRevision(dir: string): ReplicationCounters {
  const current = readReplicationCounters(dir);
  const next = { epoch: current.epoch, revision: current.revision + 1 };
  writeCounters(dir, next);
  return next;
}

// ---------------------------------------------------------------------------
// Creating a checkpoint (primary side)
// ---------------------------------------------------------------------------

export interface CreateCheckpointOptions {
  identity: AgentIdentity;
  counters: ReplicationCounters;
  state: ReplicationState;
  /** The signed tree head over `state.log`, from the same key as the registry's card. */
  treeHead: string;
  now?: Date;
}

/**
 * Sign a complete checkpoint.
 *
 * The signature is the registry's own verification key, the one its card publishes, so a replica
 * that pins that key is checking the same identity a verifier checks when it reads a status list.
 */
export async function createRegistryCheckpoint(options: CreateCheckpointOptions): Promise<string> {
  const { identity, counters, state } = options;
  const key = identity.keys.verification;
  if (state.registry_did !== identity.did) {
    throw new PassportError(
      `a checkpoint names ${state.registry_did}, but this registry's key belongs to ${identity.did}`,
    );
  }
  const leafHashes = state.log.map((entry) => leafHash(entry));
  const root = merkleRoot(leafHashes);
  const payload: CheckpointPayload = {
    iss: identity.did,
    typ: CHECKPOINT_TYPE,
    epoch: counters.epoch,
    revision: counters.revision,
    tree_size: state.log.length,
    root,
    tree_head: options.treeHead,
    iat: Math.floor((options.now ?? new Date()).getTime() / 1000),
    state,
  };
  const signing = await signingKey(key);
  return await new CompactSign(new TextEncoder().encode(JSON.stringify(payload)))
    .setProtectedHeader({ alg: "EdDSA", typ: "JWT", kid: keyIdFor(identity.did, key.keyId) })
    .sign(signing);
}

// ---------------------------------------------------------------------------
// Verifying a checkpoint (replica side)
// ---------------------------------------------------------------------------

export interface VerifiedCheckpoint {
  /** The JWS exactly as it arrived, which is what gets installed. */
  checkpoint: string;
  payload: CheckpointPayload;
  card: RegistryCard;
  statusListId: string;
}

export interface CheckpointVerdict {
  valid: boolean;
  errors: string[];
  checkpoint: VerifiedCheckpoint | null;
}

function refusal(errors: string[]): CheckpointVerdict {
  return { valid: false, errors, checkpoint: null };
}

/**
 * Verify a checkpoint before a single byte of it is used.
 *
 * The pin is what makes this worth anything. A checkpoint carries the registry's own card, and that
 * card is self-signed: it proves the holder of a key produced it and nothing about which key. So the
 * replica is configured with the multibase key it expects, the card has to name that key, and the
 * checkpoint has to verify under it. Everything else here is arithmetic: recompute the root from the
 * entries, check the signed tree head covers the same log, and check the status list agrees with the
 * records it describes.
 */
export async function verifyRegistryCheckpoint(options: {
  checkpoint: string;
  /** The registry DID this replica follows. */
  expectedIssuer: string;
  /** The verification key the operator pinned, multibase. Required: see above. */
  pinnedKey: string;
}): Promise<CheckpointVerdict> {
  try {
    return await verifyUnguarded(options);
  } catch (error) {
    return refusal([`the checkpoint could not be read (${error instanceof Error ? error.message : "?"})`]);
  }
}

async function verifyUnguarded(options: {
  checkpoint: string;
  expectedIssuer: string;
  pinnedKey: string;
}): Promise<CheckpointVerdict> {
  const errors: string[] = [];
  const parts = options.checkpoint.split(".");
  if (parts.length !== 3) return refusal(["a checkpoint is a compact JWS with three parts"]);
  let payload: CheckpointPayload;
  let header: Record<string, unknown>;
  try {
    payload = JSON.parse(Buffer.from(parts[1] as string, "base64url").toString("utf8")) as CheckpointPayload;
    header = decodeCredentialHeader(options.checkpoint);
  } catch {
    return refusal(["the checkpoint payload is not base64url JSON"]);
  }
  if (payload === null || typeof payload !== "object") return refusal(["the checkpoint payload is not an object"]);
  if (payload.typ !== CHECKPOINT_TYPE) errors.push(`typ is ${String(payload.typ)}, not ${CHECKPOINT_TYPE}`);
  if (header.alg !== "EdDSA") errors.push(`the checkpoint is signed with alg ${String(header.alg)}, not EdDSA`);
  if (payload.iss !== options.expectedIssuer) {
    errors.push(`this checkpoint is from ${String(payload.iss)}, and this replica follows ${options.expectedIssuer}`);
  }
  for (const field of ["epoch", "revision", "tree_size", "iat"] as const) {
    if (!Number.isSafeInteger(payload[field]) || (payload[field] as number) < 0) {
      errors.push(`${field} must be a non-negative integer, got ${String(payload[field])}`);
    }
  }
  const state = payload.state;
  if (state === null || typeof state !== "object") return refusal([...errors, "the checkpoint carries no state"]);
  if (state.registry_did !== payload.iss) {
    errors.push(`the state is about ${String(state.registry_did)} but the checkpoint is signed by ${payload.iss}`);
  }

  // The card, and the pin that makes the card mean something.
  const cardVerdict = await verifyRegistryCard(state.registry_card, payload.iss);
  if (!cardVerdict.valid || !cardVerdict.card) {
    return refusal([...errors, ...cardVerdict.errors.map((error) => `the registry card does not verify: ${error}`)]);
  }
  const card = cardVerdict.card;
  if (typeof header.kid !== "string") return refusal([...errors, "the checkpoint has no kid"]);
  let fragment: string;
  try {
    const parsed = parseKeyId(header.kid);
    if (parsed.did !== payload.iss) errors.push(`the kid names ${parsed.did}, not ${payload.iss}`);
    fragment = parsed.fragment;
  } catch (error) {
    return refusal([...errors, `the checkpoint kid is not a key id: ${error instanceof Error ? error.message : "?"}`]);
  }
  // Judged at the checkpoint's own instant, not the wall clock: this asks whether the key was current
  // when the statement was signed, and a replica reading a checkpoint from yesterday is not making a
  // new authorisation.
  const key = findKey(card.payload, fragment, { at: instantOf(payload.iat) });
  if (!key) return refusal([...errors, `the card holds no key ${fragment}`]);
  if (key.public_key_multibase !== options.pinnedKey) {
    return refusal([
      ...errors,
      `this checkpoint is signed by ${key.public_key_multibase}, and this replica pinned ${options.pinnedKey}`,
    ]);
  }
  try {
    await compactVerify(options.checkpoint, publicJwkFromMultibase(key.public_key_multibase), { algorithms: ["EdDSA"] });
  } catch (error) {
    return refusal([...errors, `the checkpoint signature does not verify: ${error instanceof Error ? error.message : "?"}`]);
  }

  // The tree: recompute the root from the entries rather than believing the one in the payload.
  if (!Array.isArray(state.log)) return refusal([...errors, "the state carries no log"]);
  if (state.log.length !== payload.tree_size) {
    errors.push(`the checkpoint says tree_size ${payload.tree_size} and carries ${state.log.length} entries`);
  }
  const root = merkleRoot(state.log.map((entry) => leafHash(entry)));
  if (root !== payload.root) errors.push(`the root of the carried log is ${root}, not ${String(payload.root)}`);
  const headVerdict = await verifyTreeHead({
    head: payload.tree_head,
    issuerCard: state.registry_card,
    expectedIssuer: payload.iss,
  });
  if (!headVerdict.valid) {
    errors.push(...headVerdict.errors.map((error) => `the signed tree head does not verify: ${error}`));
  } else if (headVerdict.treeSize !== payload.tree_size || headVerdict.root !== payload.root) {
    errors.push(
      `the signed tree head covers ${String(headVerdict.treeSize)} entries with root ${String(headVerdict.root)}, not ${payload.tree_size} with ${String(payload.root)}`,
    );
  }

  // Records and the status list, which is where a replica would otherwise serve a lie.
  if (!Array.isArray(state.records)) return refusal([...errors, "the state carries no records"]);
  if (!Number.isSafeInteger(state.next_index) || state.next_index < 0) {
    errors.push(`next_index must be a non-negative integer, got ${String(state.next_index)}`);
  }
  if (!isDateSeconds(payload.iat)) return refusal([...errors, "checkpoint iat is not a date"]);
  const listPayload = decodeStatusListCredential(state.status_list);
  const listHeader = decodeCredentialHeader(state.status_list);
  if (listPayload.iss !== payload.iss || listHeader.kid !== header.kid) {
    return refusal([...errors, "the status list must be issued by the pinned registry verification key"]);
  }
  // The checkpoint is an archival statement. Check the list at capture time; a relying party
  // reading its bytes today still applies its own expiry and freshness policy.
  const status = await verifyStatusListCredential({
    credential: state.status_list,
    ctx: { cards: { [payload.iss]: state.registry_card } },
    now: instantOf(payload.iat),
    clockSkewSeconds: 0,
  });
  if (status.list === null) return refusal([...errors, ...status.errors]);
  const list = status.list;
  const listId = new URL(list.id);
  if ((listId.protocol !== "http:" && listId.protocol !== "https:") || listId.username || listId.password ||
      listId.hash || listId.search || !listId.pathname.endsWith("/statuslist") ||
      listPayload.credentialSubject?.id !== `${list.id}#list` ||
      listPayload.credentialSubject?.type !== "BitstringStatusList") {
    return refusal([...errors, "invalid status-list id or credential subject in checkpoint"]);
  }
  if (list.serial === null || !Number.isSafeInteger(list.serial) || list.serial < 1 ||
      list.serial !== state.status_list_serial) {
    errors.push(`the status list's serial ${String(list.serial)} is invalid or does not match the checkpoint`);
  }
  if (!isDateSeconds(listPayload.iat) || listPayload.iat > payload.iat) {
    errors.push("the status list must have been issued by the checkpoint time");
  }
  const { bits, size } = list;
  const knownIndexes = new Set<number>();
  for (const record of state.records) {
    const index = record.status_list_index;
    if (!Number.isSafeInteger(index) || index < 0 || index >= size || index >= state.next_index) {
      errors.push(`record ${record.did} holds index ${String(index)} outside the allocated status list`);
      continue;
    }
    if (knownIndexes.has(index)) errors.push(`two records claim status-list index ${index}`);
    knownIndexes.add(index);
    const shouldBeSet = record.revoked || record.deactivated;
    if (bitAt(bits, index) !== shouldBeSet) {
      errors.push(`the status-list bit for ${record.did} at index ${index} disagrees with the record`);
    }
  }
  // A set bit with no record behind it describes a revocation the checkpoint cannot explain.
  for (let index = 0; index < size; index += 1) {
    if (bitAt(bits, index) && !knownIndexes.has(index)) {
      errors.push(`the status list sets bit ${index}, and no record in this checkpoint holds that index`);
      break;
    }
  }

  if (errors.length > 0) return refusal(errors);
  return { valid: true, errors: [], checkpoint: { checkpoint: options.checkpoint, payload, card, statusListId: list.id } };
}

// ---------------------------------------------------------------------------
// Comparing a candidate with what is installed
// ---------------------------------------------------------------------------

export type CheckpointComparison = "new" | "repeat" | "stale" | "fork";

export interface ComparisonResult {
  verdict: CheckpointComparison;
  reasons: string[];
}

/**
 * Is the candidate newer than what this replica holds, the same thing again, or a contradiction?
 *
 * An inclusion proof for one leaf does not show that one tree extends another, so the check is the
 * prefix: the candidate's first `previous.tree_size` leaves have to reproduce the root the previous
 * checkpoint was signed over. A mismatch is a fork, which is evidence, not a repair: the replica
 * keeps what it has and stops claiming readiness.
 */
export function compareCheckpoints(previous: CheckpointPayload, next: CheckpointPayload): ComparisonResult {
  if (next.epoch < previous.epoch) {
    return { verdict: "stale", reasons: [`the checkpoint is at epoch ${next.epoch}, and ${previous.epoch} is installed`] };
  }
  if (next.epoch === previous.epoch && next.revision < previous.revision) {
    return {
      verdict: "stale",
      reasons: [`the checkpoint is revision ${next.revision} at epoch ${next.epoch}, and ${previous.revision} is installed`],
    };
  }
  const previousSerial = previous.state.status_list_serial;
  const candidateSerial = next.state.status_list_serial;
  if (candidateSerial < previousSerial) {
    return { verdict: "stale", reasons: [`status-list serial ${candidateSerial} is below installed serial ${previousSerial}`] };
  }
  if (candidateSerial === previousSerial && next.state.status_list !== previous.state.status_list) {
    return { verdict: "fork", reasons: [`different signed status lists claim serial ${previousSerial}`] };
  }
  const samePosition = next.epoch === previous.epoch && next.revision === previous.revision;
  if (samePosition && next.root === previous.root && next.tree_size === previous.tree_size) {
    return { verdict: "repeat", reasons: [] };
  }
  if (samePosition) {
    return {
      verdict: "fork",
      reasons: [
        `two different checkpoints claim epoch ${next.epoch} revision ${next.revision}: roots ${previous.root} and ${next.root}`,
      ],
    };
  }
  if (next.tree_size < previous.tree_size) {
    return {
      verdict: "stale",
      reasons: [
        `the checkpoint has ${next.tree_size} entries and ${previous.tree_size} are installed: a tree that shrank is a rollback, whatever its revision says`,
      ],
    };
  }
  const hashes = next.state.log.map((entry) => leafHash(entry));
  const prefixRoot = merkleRoot(hashes.slice(0, previous.tree_size));
  if (prefixRoot !== previous.root) {
    return {
      verdict: "fork",
      reasons: [
        `the first ${previous.tree_size} entries of this checkpoint hash to ${prefixRoot}, and the installed checkpoint was signed over ${previous.root}: this is not the same log`,
      ],
    };
  }
  return { verdict: "new", reasons: [] };
}

// ---------------------------------------------------------------------------
// Installing (replica side)
// ---------------------------------------------------------------------------

/** A missing checkpoint is a fresh directory; a present but unreadable one is an error. */
export function loadInstalledCheckpoint(dir: string): string | null {
  const path = join(dir, CHECKPOINT_FILE);
  try {
    return readFileSync(path, "utf8").trim();
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw error;
  }
}

/** Use this for state loaded from disk, not an untrusted candidate received during polling. */
export async function verifyInstalledCheckpoint(
  checkpoint: string,
  pin: { expectedIssuer: string; pinnedKey: string },
): Promise<VerifiedCheckpoint> {
  const verdict = await verifyRegistryCheckpoint({ checkpoint, ...pin });
  if (verdict.checkpoint === null) {
    throw new PassportError(`installed checkpoint could not be verified: ${verdict.errors.join("; ")}`);
  }
  return verdict.checkpoint;
}

/**
 * Replace the installed checkpoint atomically.
 *
 * A request must never see records from one checkpoint beside the status list of another, so the
 * file is written whole and renamed over the old one: a reader sees the old checkpoint or the new
 * one, and the in-memory swap happens only after the rename has landed.
 */
export function installCheckpoint(dir: string, checkpoint: string): void {
  mkdirSync(dir, { recursive: true });
  const path = join(dir, CHECKPOINT_FILE);
  const tmp = `${path}.${process.pid}.${Date.now()}.tmp`;
  writeFileSync(tmp, `${checkpoint}\n`, { mode: 0o600 });
  renameSync(tmp, path);
}

/** Read the payload of an installed checkpoint without verifying it. */
export function readCheckpointPayload(checkpoint: string): CheckpointPayload {
  const parts = checkpoint.split(".");
  if (parts.length !== 3) throw new PassportError("a checkpoint is a compact JWS with three parts");
  return JSON.parse(Buffer.from(parts[1] as string, "base64url").toString("utf8")) as CheckpointPayload;
}

// ---------------------------------------------------------------------------
// Fetching (replica side)
// ---------------------------------------------------------------------------

export interface FetchCheckpointOptions {
  primaryUrl: string;
  token: string;
  ca?: string | string[];
  timeoutMs?: number;
  /** A whole-log checkpoint is much larger than a status list. Default 64 MiB. */
  maxBytes?: number;
}

export async function fetchCheckpoint(options: FetchCheckpointOptions): Promise<string> {
  const url = `${options.primaryUrl.replace(/\/+$/, "")}/replication/checkpoint`;
  const response = await httpRequest(url, {
    accept: "application/jwt",
    headers: { authorization: `Bearer ${options.token}` },
    timeoutMs: options.timeoutMs ?? 15_000,
    maxBytes: options.maxBytes ?? 64 * 1024 * 1024,
    ...(options.ca !== undefined ? { ca: options.ca } : {}),
  });
  if (response.status !== 200) {
    throw new HttpError(`${url} answered ${response.status}: ${response.body.slice(0, 200)}`, response.status);
  }
  return response.body.trim();
}

// ---------------------------------------------------------------------------
// The replica's read side
// ---------------------------------------------------------------------------

const READ_ONLY = "this registry is a read-only replica: it does not write, sign or administer anything";

/**
 * A replica's store: every read comes from one installed checkpoint, and every write refuses.
 *
 * The interface is the same one the JSON and SQLite stores implement, so the server's read routes
 * do not know which of the three they are talking to. The write methods exist only to fail loudly:
 * a route that reached one of them would be a bug in the replica's read-only guard, and a clear
 * refusal is better than a record written into a store nobody replicates.
 */
type ReplicaView = {
  checkpoint: VerifiedCheckpoint;
  records: ReadonlyMap<string, RegistryRecord>;
};

function freezeCheckpoint(value: unknown): void {
  if (typeof value !== "object" || value === null || Object.isFrozen(value)) return;
  Object.freeze(value);
  for (const item of Object.values(value)) freezeCheckpoint(item);
}

export class ReplicaStore implements RegistryBackend {
  readonly dir: string;
  private current: ReplicaView | null = null;
  private readonly requests = new AsyncLocalStorage<{ view: ReplicaView | null }>();
  private view(): ReplicaView | null {
    const pinned = this.requests.getStore();
    return pinned === undefined ? this.current : pinned.view;
  }

  withPinnedView<T>(body: () => T): T {
    return this.requests.run({ view: this.current }, body);
  }

  private readonly configuredDid: string;
  /** Wall clock of the last authentic checkpoint response, even when it was stale. */
  lastContactAt: number | null = null;
  private latestInvalid: string[] | null = null;
  private latchedFork: string[] | null = null;
  private forkDurable = false;
  private readonly serveLock?: RegistryServeLock;
  /** History of the most recent refusal, kept even after current health recovers. */
  refusal: { kind: "invalid" | "stale" | "fork" | "unreachable"; reasons: string[]; at: number } | null = null;

  constructor(options: { dir: string; registryDid?: string; serveLock?: RegistryServeLock }) {
    this.dir = options.dir;
    mkdirSync(this.dir, { recursive: true });
    this.configuredDid = options.registryDid ?? "";
    if (options.serveLock) this.serveLock = options.serveLock;
    try {
      const held = JSON.parse(readFileSync(join(this.dir, FORK_LATCH_FILE), "utf8")) as { reasons?: unknown };
      if (!Array.isArray(held.reasons) || held.reasons.some((reason) => typeof reason !== "string")) {
        throw new PassportError("the replica fork latch is unreadable");
      }
      this.latchedFork = held.reasons;
      this.forkDurable = true;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    }
  }

  get registryDid(): string {
    return this.installedCheckpoint()?.payload.iss ?? this.configuredDid;
  }

  get identity(): AgentIdentity {
    throw new PassportError(`${READ_ONLY}: a replica holds no signing identity, so it cannot issue a credential`);
  }

  get adminToken(): string {
    throw new PassportError(`${READ_ONLY}: a replica has no admin token`);
  }

  /** The checkpoint this replica serves, once one has been verified and installed. */
  installedCheckpoint(): VerifiedCheckpoint | null {
    return this.view()?.checkpoint ?? null;
  }

  /**
   * Anchors and snapshots as the primary stored them, read out of the checkpoint this replica serves.
   * A replica computes nothing and writes nothing: what it answers with is what the primary signed.
   */
  putAnchor(_anchor: VcAnchor): VcAnchor {
    throw new PassportError(`${READ_ONLY}: a replica stores nothing; an anchor belongs to the primary`);
  }

  getAnchor(vcHash: string): VcAnchor | null {
    return (this.view()?.checkpoint.payload.state.anchors ?? []).find((anchor) => anchor.vc_hash === vcHash) ?? null;
  }

  anchors(): VcAnchor[] {
    return this.view()?.checkpoint.payload.state.anchors ?? [];
  }

  putSnapshot(_record: StoredSnapshot): { stored: boolean; reason: string | null } {
    throw new PassportError(`${READ_ONLY}: a replica stores nothing; a snapshot is stored by the primary`);
  }

  getSnapshot(id: string): StoredSnapshot | null {
    return (this.view()?.checkpoint.payload.state.snapshots ?? []).find((record) => record.snapshot_id === id) ?? null;
  }

  snapshots(): StoredSnapshot[] {
    return this.view()?.checkpoint.payload.state.snapshots ?? [];
  }

  adopt(verified: VerifiedCheckpoint): void {
    const records = new Map(verified.payload.state.records.map((record) => [record.did, record]));
    freezeCheckpoint(verified);
    this.current = { checkpoint: verified, records };
  }

  markContact(at: number = Date.now()): void {
    this.lastContactAt = at;
    this.latestInvalid = null;
  }

  hasFork(): boolean {
    return this.latchedFork !== null;
  }

  recordRefusal(kind: "invalid" | "stale" | "fork" | "unreachable", reasons: string[], at: number = Date.now()): void {
    this.refusal = { kind, reasons, at };
    if (kind === "invalid") this.latestInvalid = reasons;
    if (kind !== "fork" || this.forkDurable) return;
    this.latchedFork ??= [...reasons];
    const lock = this.serveLock ?? acquireRegistryServeLock(this.dir);
    try {
      lock.assertHeld(this.dir);
      persistForkLatch(this.dir, this.latchedFork, at);
      this.forkDurable = true;
    } finally {
      if (this.serveLock === undefined) lock.release();
    }
  }

  /**
   * Whether this replica can serve.
   *
   * Not ready: before the first checkpoint, when the primary has not answered within the bound,
   * when what it serves was produced longer ago than the lag bound, and when the primary served a
   * checkpoint that contradicts the one installed. A primary that merely serves something older is
   * not a reason to stop answering: this replica's state is the newer one, and the refusal is
   * reported beside the answer rather than replacing it.
   */
  readiness(options: { now: number; maxStaleSeconds: number; maxLagSeconds: number }): {
    ready: boolean;
    reason?: string;
    served: { epoch: number; revision: number; tree_size: number; root: string; checkpoint_age_seconds: number } | null;
    last_contact_seconds_ago: number | null;
    last_refusal: { kind: string; reasons: string[] } | null;
  } {
    const installed = this.installedCheckpoint();
    const lastContactSecondsAgo =
      this.lastContactAt === null ? null : Math.max(0, Math.round((options.now - this.lastContactAt) / 1000));
    const refusal = this.refusal === null ? null : { kind: this.refusal.kind, reasons: this.refusal.reasons };
    if (installed === null) {
      return {
        ready: false,
        reason: "no checkpoint has been verified yet: this replica has nothing to serve",
        served: null,
        last_contact_seconds_ago: lastContactSecondsAgo,
        last_refusal: refusal,
      };
    }
    const age = Math.max(0, Math.round(options.now / 1000 - installed.payload.iat));
    const served = {
      epoch: installed.payload.epoch,
      revision: installed.payload.revision,
      tree_size: installed.payload.tree_size,
      root: installed.payload.root,
      checkpoint_age_seconds: age,
    };
    if (this.latchedFork !== null) {
      return {
        ready: false,
        reason: `a fork was detected: ${this.latchedFork.join("; ")}. This replica keeps serving its last verified checkpoint until an operator clears the fork latch`,
        served,
        last_contact_seconds_ago: lastContactSecondsAgo,
        last_refusal: refusal,
      };
    }
    if (this.latestInvalid !== null) {
      return {
        ready: false,
        reason: `the primary served a checkpoint that does not verify: ${this.latestInvalid.slice(0, 3).join("; ")}`,
        served,
        last_contact_seconds_ago: lastContactSecondsAgo,
        last_refusal: refusal,
      };
    }
    if (lastContactSecondsAgo === null) {
      return {
        ready: false,
        reason: "this replica has not reached its primary since it started",
        served,
        last_contact_seconds_ago: null,
        last_refusal: refusal,
      };
    }
    if (lastContactSecondsAgo > options.maxStaleSeconds) {
      return {
        ready: false,
        reason: `the last verified contact with the primary was ${lastContactSecondsAgo}s ago, past the ${options.maxStaleSeconds}s bound`,
        served,
        last_contact_seconds_ago: lastContactSecondsAgo,
        last_refusal: refusal,
      };
    }
    if (age > options.maxLagSeconds) {
      return {
        ready: false,
        reason: `the checkpoint this replica serves was produced ${age}s ago, past the ${options.maxLagSeconds}s lag bound: the primary has not published a newer one`,
        served,
        last_contact_seconds_ago: lastContactSecondsAgo,
        last_refusal: refusal,
      };
    }
    return { ready: true, served, last_contact_seconds_ago: lastContactSecondsAgo, last_refusal: refusal };
  }

  get(did: string): RegistryRecord | null {
    return this.view()?.records.get(did) ?? null;
  }

  all(): RegistryRecord[] {
    return [...(this.view()?.records.values() ?? [])].sort((left, right) => left.status_list_index - right.status_list_index);
  }

  /**
   * A replica does not hold the PUP register, and it does not register anybody: it serves the primary's records.
   * Refusing by name is the honest answer - a replica that answered "no commitments" would be telling a
   * registering agent that the primary's register is empty.
   */
  pupStatePresent(): boolean {
    // A replica reads the primary's register rather than keeping one, so it answers the same way for every store:
    // the register is not here, which is a refusal and not an empty register.
    return false;
  }

  pupRegisterProblem(): string | null {
    // Nothing to report beyond `pupStatePresent`: a replica has no register to be inconsistent with its records.
    return null;
  }

  pupCommitments(): { commitment: string; added_at: string }[] {
    throw new PassportError(
      "this replica holds no PUP register: the register is the primary's record, and a replica that answered for it would be claiming the primary has admitted nobody",
    );
  }

  pupNullifiers(): { value: string; kind: "entropy" | "device"; added_at: string }[] {
    throw new PassportError("this replica holds no PUP register: the register is the primary's record");
  }

  recordPup(_input: { commitment: string; nullifier: string; device_nullifier: string; now?: Date }): void {
    throw new PassportError(
      "a replica does not admit anybody, so it does not record a commitment: registration is the primary's act",
    );
  }

  reservedIndex(did: string): number | null {
    return this.get(did)?.status_list_index ?? this.reservations().find((entry) => entry.did === did)?.index ?? null;
  }

  reservedCount(): number {
    const records = this.view()?.records;
    return (records?.size ?? 0) + this.reservations().filter((entry) => !records?.has(entry.did)).length;
  }

  reservedIndexes(): number[] {
    const indexes = new Set<number>();
    for (const record of this.view()?.records.values() ?? []) indexes.add(record.status_list_index);
    for (const entry of this.reservations()) indexes.add(entry.index);
    return [...indexes];
  }

  captureCheckpointState(): CheckpointSnapshot {
    throw new PassportError("only a primary can capture a checkpoint");
  }

  reservations(): { did: string; index: number; reserved_at: string | null }[] {
    return this.installedCheckpoint()?.payload.state.reservations ?? [];
  }

  nextIndex(): number {
    return this.installedCheckpoint()?.payload.state.next_index ?? 0;
  }

  logEntries(): LogEntry[] {
    return this.installedCheckpoint()?.payload.state.log ?? [];
  }

  transaction<T>(body: () => T): T {
    return body();
  }

  register(): RegistryRecord {
    throw new PassportError(READ_ONLY);
  }

  revoke(): RegistryRecord {
    throw new PassportError(READ_ONLY);
  }

  deactivate(): RegistryRecord {
    throw new PassportError(READ_ONLY);
  }

  suspend(): RegistryRecord {
    throw new PassportError(READ_ONLY);
  }

  liftSuspension(): RegistryRecord {
    throw new PassportError(READ_ONLY);
  }

  setMtpPeriod(): RegistryRecord {
    throw new PassportError(READ_ONLY);
  }

  mtpPeriod(did: string): string | null {
    return this.get(did)?.mtp_period ?? null;
  }

  reserve(): number {
    throw new PassportError(READ_ONLY);
  }

  releaseStaleReservations(): number {
    throw new PassportError(READ_ONLY);
  }

  releaseReservation(): boolean {
    throw new PassportError(READ_ONLY);
  }

  bumpTrustListSerial(): number {
    throw new PassportError(READ_ONLY);
  }

  bumpStatusListSerial(): number {
    throw new PassportError(READ_ONLY);
  }

  appendLog(): void {
    throw new PassportError(READ_ONLY);
  }
}

function persistForkLatch(dir: string, reasons: string[], at: number): void {
  const latch = join(dir, FORK_LATCH_FILE);
  const temp = `${latch}.${randomUUID()}.tmp`;
  try {
    const file = openSync(temp, "wx", 0o600);
    try {
      writeFileSync(file, `${JSON.stringify({ reasons, at })}\n`);
      fsyncSync(file);
    } finally {
      closeSync(file);
    }
    renameSync(temp, latch);
    const parent = openSync(dir, "r");
    try {
      fsyncSync(parent);
    } finally {
      closeSync(parent);
    }
  } finally {
    rmSync(temp, { force: true });
  }
}

// ---------------------------------------------------------------------------
// Promotion
// ---------------------------------------------------------------------------

/**
 * Turn a replica's directory into a writable primary.
 *
 * The state it holds is the last checkpoint, so promotion writes that state into the store a primary
 * reads and advances the epoch. Two things it refuses, because they are the difference between a
 * promotion and a second writer:
 *
 *   - a directory with no checkpoint: there is nothing to promote;
 *   - a directory with no signing key for the replicated DID: the state is here, but a primary has to
 *     sign, and the key has to arrive out of band from the fenced primary. Handing it to a replica
 *     as part of the checkpoint would put the registry's private key on every copy.
 *
 * It does not fence anything. The operator has to stop the old primary; an epoch in a new checkpoint
 * cannot reach a node that cannot be reached.
 */
export async function promoteReplicaDirectory(options: { dir: string; now?: Date }): Promise<{
  epoch: number;
  registryDid: string;
  records: number;
  treeSize: number;
}> {
  if (!existsSync(options.dir)) throw new PassportError(`${options.dir} holds no ${CHECKPOINT_FILE}: there is no replicated state here to promote`);
  const lock = acquireRegistryServeLock(options.dir);
  try {
    return await promoteLockedReplicaDirectory(options, lock);
  } finally {
    lock.release();
  }
}

async function promoteLockedReplicaDirectory(options: { dir: string; now?: Date }, lock: RegistryServeLock): Promise<{
  epoch: number;
  registryDid: string;
  records: number;
  treeSize: number;
}> {
  const assertNoFork = (): void => {
    if (existsSync(join(options.dir, FORK_LATCH_FILE))) throw new PassportError("resolve and clear the replica fork latch before promotion");
  };
  assertNoFork();
  const checkpoint = loadInstalledCheckpoint(options.dir);
  if (checkpoint === null) {
    throw new PassportError(
      `${options.dir} holds no ${CHECKPOINT_FILE}: there is no replicated state here to promote`,
    );
  }
  const keysFile = join(options.dir, "registry.keys.json");
  if (!existsSync(keysFile)) {
    throw new PassportError(
      `${options.dir} holds no registry.keys.json: promotion needs the registry's signing key from the fenced primary`,
    );
  }
  // The key file arrives out of band. The checkpoint cannot choose its own issuer or trust anchor.
  const identity = identityFromFile(JSON.parse(readFileSync(keysFile, "utf8")) as AgentKeyFile);
  const { payload } = await verifyInstalledCheckpoint(checkpoint, {
    expectedIssuer: identity.did,
    pinnedKey: identity.keys.verification.publicKeyMultibase,
  });
  lock.assertHeld(options.dir);
  assertNoFork();
  const storeFile = join(options.dir, "registry.json");
  if (existsSync(storeFile)) {
    throw new PassportError(
      `${storeFile} already exists: this directory is already a writable registry, and writing a checkpoint over it would replace records a writer may have added`,
    );
  }
  const state = payload.state;
  const now = (options.now ?? new Date()).toISOString();
  writeFileSync(
    storeFile,
    `${JSON.stringify(
      {
        registry_did: state.registry_did,
        next_index: state.next_index,
        records: Object.fromEntries(state.records.map((record) => [record.did, record])),
        reservations: Object.fromEntries(state.reservations.map((entry) => [entry.did, entry.index])),
        reservation_times: Object.fromEntries(
          state.reservations
            .filter((entry) => entry.reserved_at !== null)
            .map((entry) => [entry.did, entry.reserved_at as string]),
        ),
        trust_list_serial: 0,
        status_list_serial: state.status_list_serial,
        log: state.log,
        updated_at: now,
      },
      null,
      2,
    )}\n`,
    { mode: 0o600 },
  );
  // The epoch comes from the checkpoint, not from this directory's counters: a replica never wrote
  // counters, and a promotion that started counting from zero would hand the new generation the
  // number an older one already used.
  const epoch = Math.max(readReplicationCounters(options.dir).epoch, payload.epoch) + 1;
  writeCounters(options.dir, { epoch, revision: 0 });
  rmSync(join(options.dir, CHECKPOINT_FILE), { force: true });
  return { epoch, registryDid: state.registry_did, records: state.records.length, treeSize: payload.tree_size };
}
