// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A SQLite backend for the registry (Seshat v0.4, Phase 6).
 *
 * Same interface as the JSON-file store, so the server does not know which one it has. It
 * uses `node:sqlite`, which ships with Node 22 and is flagged experimental there: no
 * dependency, and the caveat is stated rather than hidden.
 *
 * What it buys over the file: writes are transactional, so two registrations arriving at once
 * cannot lose each other, and the registry survives a crash mid-write instead of leaving a
 * half-written JSON file. What it does not buy: any concurrency beyond SQLite's own locking,
 * and no migration story beyond "create the table if it is not there".
 */

import { createRequire } from "node:module";
import type { DatabaseSync } from "node:sqlite";
import { join } from "node:path";
import { mkdirSync } from "node:fs";
import { PassportError } from "./issue.js";
import { recoveryUse, type RecoveryUse } from "./recovery.js";
import type { SanctionLiftBasis } from "./registry.js";
import {
  loadOrCreateAdminToken,
  loadOrCreateRegistryIdentity,
  type RegistryBackend,
  type RegistryKind,
  type RegistryRecord,
  assertExpectedPrevious,
} from "./registry.js";
import type { LogEntry } from "./log.js";
import { snapshotRefusal, type StoredSnapshot, type VcAnchor } from "./l3.js";
import type { CheckpointSnapshot } from "./replication.js";
import type { AgentIdentity, IssuerRole, LayerKey } from "./types.js";
import type { DidDocument } from "./didresolver.js";

const nodeRequire = createRequire(import.meta.url);

/**
 * `node:sqlite` only exists from Node 22.5. Resolving it when the backend is constructed rather
 * than when this module is imported keeps the JSON-file store (the default) working on Node 20,
 * and turns a missing builtin into a sentence instead of a crash at import time.
 */
function databaseSync(): typeof import("node:sqlite").DatabaseSync {
  try {
    return (nodeRequire("node:sqlite") as typeof import("node:sqlite")).DatabaseSync;
  } catch {
    throw new PassportError(
      "the sqlite backend needs node:sqlite, which ships with Node 22.5 and later; use the JSON file store on Node 20",
    );
  }
}

const SCHEMA = `
CREATE TABLE IF NOT EXISTS meta (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS records (
  did               TEXT PRIMARY KEY,
  kind              TEXT NOT NULL,
  issuer_role       TEXT,
  registered_at     TEXT NOT NULL,
  passport_hash     TEXT NOT NULL,
  c1_credential     TEXT NOT NULL,
  did_document      TEXT NOT NULL,
  status_list_index INTEGER NOT NULL UNIQUE,
  revoked           INTEGER NOT NULL DEFAULT 0,
  revoked_at        TEXT,
  revoked_reason    TEXT,
  revoked_authority TEXT,
  deactivated       INTEGER NOT NULL DEFAULT 0,
  deactivated_at    TEXT,
  deactivated_reason TEXT,
  credentials_hash  TEXT,
  home_registry     TEXT,
  possession        TEXT,
  layers            TEXT,
  sanction_suspended INTEGER NOT NULL DEFAULT 0,
  sanction_since     TEXT,
  sanction_reason    TEXT,
  sanction_authority TEXT,
  sanction_lifted_at TEXT,
  sanction_lifted_by TEXT,
  sanction_lifted_on TEXT,
  mtp_period         TEXT
);
CREATE TABLE IF NOT EXISTS reservations (
  did               TEXT PRIMARY KEY,
  status_list_index INTEGER NOT NULL UNIQUE,
  reserved_at       TEXT
);
CREATE TABLE IF NOT EXISTS log_entries (
  seq   INTEGER PRIMARY KEY AUTOINCREMENT,
  entry TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS anchors (
  vc_hash TEXT PRIMARY KEY,
  record  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS snapshots (
  snapshot_id TEXT PRIMARY KEY,
  record      TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS pup_commitments (
  commitment TEXT PRIMARY KEY,
  added_at   TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS pup_nullifiers (
  value    TEXT PRIMARY KEY,
  kind     TEXT NOT NULL,
  added_at TEXT NOT NULL
);
`;

/**
 * Columns added after the first databases were written. `CREATE TABLE IF NOT EXISTS` does not
 * touch an existing table, so a database created by an older build is migrated here, one
 * `ALTER TABLE` per missing column, before anything reads or writes a record.
 */
const ADDED_COLUMNS: { name: string; declaration: string }[] = [
  { name: "deactivated", declaration: "INTEGER NOT NULL DEFAULT 0" },
  { name: "deactivated_at", declaration: "TEXT" },
  { name: "deactivated_reason", declaration: "TEXT" },
  { name: "credentials_hash", declaration: "TEXT" },
  { name: "home_registry", declaration: "TEXT" },
  // The proof of possession that authorised the record, kept so a verifier can check who authorised
  // it instead of taking the registry's word (tenth pass, the equivocation veto).
  { name: "possession", declaration: "TEXT" },
  // The layers the passport carried at registration (R-096): coverage is measured over the population
  // this registry holds, and a record without the list counts as a gap rather than as a full passport.
  { name: "layers", declaration: "TEXT" },
  // Which of the three authorities revoked the record (R-036): self, security, governance. A record
  // revoked before this was recorded carries null, and null means "not recorded", not "no authority".
  { name: "revoked_authority", declaration: "TEXT" },
  // R-099: a sanction the registry imposed, which is a different thing from a passport declaring itself
  // suspended on its way out (R-032). Absent means never sanctioned.
  { name: "sanction_suspended", declaration: "INTEGER NOT NULL DEFAULT 0" },
  { name: "sanction_since", declaration: "TEXT" },
  { name: "sanction_reason", declaration: "TEXT" },
  { name: "sanction_authority", declaration: "TEXT" },
  { name: "sanction_lifted_at", declaration: "TEXT" },
  { name: "sanction_lifted_by", declaration: "TEXT" },
  { name: "sanction_lifted_on", declaration: "TEXT" },
  { name: "mtp_period", declaration: "TEXT" },
];

interface RecordRow {
  possession?: string | null;
  layers?: string | null;
  did: string;
  kind: string;
  issuer_role: string | null;
  registered_at: string;
  passport_hash: string;
  c1_credential: string;
  did_document: string;
  status_list_index: number;
  revoked: number;
  revoked_at: string | null;
  revoked_reason: string | null;
  revoked_authority?: string | null;
  deactivated: number;
  deactivated_at: string | null;
  deactivated_reason: string | null;
  credentials_hash: string | null;
  home_registry: string | null;
  sanction_suspended?: number | null;
  sanction_since?: string | null;
  sanction_reason?: string | null;
  sanction_authority?: string | null;
  sanction_lifted_at?: string | null;
  sanction_lifted_by?: string | null;
  sanction_lifted_on?: string | null;
  mtp_period?: string | null;
}

function toRecord(row: RecordRow): RegistryRecord {
  return {
    did: row.did,
    kind: row.kind as RegistryKind,
    issuer_role: (row.issuer_role as IssuerRole | null) ?? null,
    registered_at: row.registered_at,
    passport_hash: row.passport_hash,
    // A record written before passports were bound carries null: the registry says so
    // rather than pretending the passport matches.
    credentials_hash: row.credentials_hash ?? "",
    // A record written before federation is homed at the registry that holds it, which is
    // true by construction: this registry reserved the DID's bit and registered the passport.
    home_registry: row.home_registry ?? "",
    c1_credential: row.c1_credential,
    possession: row.possession ?? null,
    did_document: JSON.parse(row.did_document) as DidDocument,
    status_list_index: row.status_list_index,
    revoked: row.revoked === 1,
    revoked_at: row.revoked_at,
    revoked_reason: row.revoked_reason,
    revoked_authority: (row.revoked_authority as RegistryRecord["revoked_authority"]) ?? null,
    deactivated: row.deactivated === 1,
    deactivated_at: row.deactivated_at,
    deactivated_reason: row.deactivated_reason,
    // Absent means the record was written before the list was kept: coverage counts it as a gap rather
    // than assuming the passport was full (R-096).
    ...(row.layers === null || row.layers === undefined
      ? {}
      : { layers: JSON.parse(row.layers) as RegistryRecord["layers"] }),
    // Absent means never sanctioned: a record written before the field existed is not a suspended one.
    ...(row.sanction_suspended === null || row.sanction_suspended === undefined
      ? {}
      : {
          sanction: {
            suspended: row.sanction_suspended === 1,
            since: row.sanction_since ?? null,
            reason: row.sanction_reason ?? null,
            authority: row.sanction_authority ?? null,
            lifted_at: row.sanction_lifted_at ?? null,
            lifted_by: row.sanction_lifted_by ?? null,
            lifted_on: (row.sanction_lifted_on as SanctionLiftBasis | null) ?? null,
          },
        }),
    mtp_period: row.mtp_period ?? null,
  };
}

export class SqliteRegistryStore implements RegistryBackend {
  readonly dir: string;
  private readonly db: DatabaseSync;

  constructor(options: { dir: string }) {
    this.dir = options.dir;
    mkdirSync(this.dir, { recursive: true });
    const DatabaseSyncImpl = databaseSync();
    this.db = new DatabaseSyncImpl(join(this.dir, "registry.sqlite"));
    this.db.exec(SCHEMA);
    // Two processes on one database contend for the write lock. Without a busy timeout the loser
    // gets SQLITE_BUSY immediately and the route answers 500; with it, it waits its turn.
    this.db.exec("PRAGMA busy_timeout = 5000");
    this.migrate();
    const identity = loadOrCreateRegistryIdentity(this.dir);
    const existing = this.meta("registry_did");
    if (!existing) this.setMeta("registry_did", identity.did);
    if (!this.meta("next_index")) this.setMeta("next_index", "0");
    if (!this.meta("trust_list_serial")) this.setMeta("trust_list_serial", "0");
    if (!this.meta("status_list_serial")) this.setMeta("status_list_serial", "0");
    // The register is marked once, when this database is first written by a build that keeps one. `CREATE TABLE IF
    // NOT EXISTS` above gives even an old database the two tables, so their presence says nothing about whether a
    // register was ever kept; an old database with records must not be marked, because its records' sources were
    // never written down and its register would read as empty (R-063, aggressive review: N3). One with no records
    // has nobody to mislead, so it is safe to mark.
    if (!this.meta("pup_initialised")) {
      const held = (this.db.prepare("SELECT count(*) AS n FROM records").get() as { n: number }).n;
      if (held === 0) this.setMeta("pup_initialised", new Date().toISOString());
    }
    loadOrCreateAdminToken(this.dir);
  }

  /**
   * One mutation, one transaction: the record, the reservation and the log entry land together or
   * not at all. A crash between them leaves a record the signed log does not cover, which is the
   * one thing the log exists to make checkable (SECURITY-REVIEW-CRYPTO-STATE 11).
   */
  private atomic<T>(body: () => T): T {
    // Joins the transaction it is already inside rather than opening a second one: SQLite refuses `BEGIN` within a
    // transaction, and a caller that wrapped several writes in `transaction()` means them to land together.
    return this.transaction(body);
  }

  private migrate(): void {
    const existing = new Set(
      (this.db.prepare("PRAGMA table_info(records)").all() as unknown as { name: string }[]).map((column) => column.name),
    );
    for (const column of ADDED_COLUMNS) {
      if (existing.has(column.name)) continue;
      this.db.exec(`ALTER TABLE records ADD COLUMN ${column.name} ${column.declaration}`);
    }
    // Reservations gained a timestamp, so a reservation that never became a record can expire. A
    // database written before it holds reservations with no time; they are left alone rather than
    // expired, because guessing when they were made would release a bit someone is about to use.
    const reservationColumns = new Set(
      (this.db.prepare("PRAGMA table_info(reservations)").all() as unknown as { name: string }[]).map(
        (column) => column.name,
      ),
    );
    if (!reservationColumns.has("reserved_at")) {
      this.db.exec("ALTER TABLE reservations ADD COLUMN reserved_at TEXT");
    }
  }

  private meta(key: string): string | null {
    const row = this.db.prepare("SELECT value FROM meta WHERE key = ?").get(key) as { value: string } | undefined;
    return row?.value ?? null;
  }

  private setMeta(key: string, value: string): void {
    this.db.prepare("INSERT INTO meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").run(key, value);
  }

  get identity(): AgentIdentity {
    return loadOrCreateRegistryIdentity(this.dir);
  }

  get registryDid(): string {
    return this.meta("registry_did") ?? this.identity.did;
  }

  get adminToken(): string {
    return loadOrCreateAdminToken(this.dir);
  }

  get(did: string): RegistryRecord | null {
    const row = this.db.prepare("SELECT * FROM records WHERE did = ?").get(did) as RecordRow | undefined;
    return row ? this.withHome(toRecord(row)) : null;
  }

  all(): RegistryRecord[] {
    const rows = this.db.prepare("SELECT * FROM records ORDER BY status_list_index").all() as unknown as RecordRow[];
    return rows.map((row) => this.withHome(toRecord(row)));
  }

  private withHome(record: RegistryRecord): RegistryRecord {
    return record.home_registry ? record : { ...record, home_registry: this.registryDid };
  }

  /**
   * A SQLite store written by this build has the two PUP tables. A store written before them answers false, and the
   * routes that depend on the register refuse rather than reading an empty register out of a missing table.
   */
  pupStatePresent(): boolean {
    return this.meta("pup_initialised") !== null;
  }

  pupRegisterProblem(): string | null {
    if (!this.pupStatePresent()) return null;
    const held = (this.db.prepare("SELECT count(*) AS n FROM records").get() as { n: number }).n;
    const commitments = (this.db.prepare("SELECT count(*) AS n FROM pup_commitments").get() as { n: number }).n;
    if (held > 0 && commitments === 0) {
      return `this store holds ${held} registration${held === 1 ? "" : "s"} from before it kept a register, so its register cannot say which sources are already in use`;
    }
    return null;
  }

  pupCommitments(): { commitment: string; added_at: string }[] {
    return this.db.prepare("SELECT commitment, added_at FROM pup_commitments ORDER BY added_at, commitment").all() as unknown as {
      commitment: string;
      added_at: string;
    }[];
  }

  pupNullifiers(): { value: string; kind: "entropy" | "device"; added_at: string }[] {
    return this.db.prepare("SELECT value, kind, added_at FROM pup_nullifiers ORDER BY added_at, value").all() as unknown as {
      value: string;
      kind: "entropy" | "device";
      added_at: string;
    }[];
  }

  recordPup(input: { commitment: string; nullifier: string; device_nullifier: string; now?: Date }): void {
    this.atomic(() => {
      const at = (input.now ?? new Date()).toISOString();
      const held = this.db.prepare("SELECT commitment FROM pup_commitments WHERE commitment = ?").get(input.commitment);
      if (held !== undefined) {
        throw new PassportError(
          `${input.commitment} is already in this registry's PUP register: a second DID on the same source is the duplicate the register exists to catch`,
        );
      }
      for (const [value, kind] of [
        [input.nullifier, "entropy"],
        [input.device_nullifier, "device"],
      ] as const) {
        const existing = this.db.prepare("SELECT value FROM pup_nullifiers WHERE value = ?").get(value);
        if (existing !== undefined) {
          throw new PassportError(
            `${value} is already in this registry's PUP register as a ${kind} nullifier: a second DID on the same source is the duplicate the register exists to catch`,
          );
        }
      }
      this.db.prepare("INSERT INTO pup_commitments (commitment, added_at) VALUES (?, ?)").run(input.commitment, at);
      this.db.prepare("INSERT INTO pup_nullifiers (value, kind, added_at) VALUES (?, ?, ?)").run(input.nullifier, "entropy", at);
      this.db.prepare("INSERT INTO pup_nullifiers (value, kind, added_at) VALUES (?, ?, ?)").run(input.device_nullifier, "device", at);
    });
  }

  bumpStatusListSerial(): number {
    const next = Number(this.meta("status_list_serial") ?? "0") + 1;
    this.setMeta("status_list_serial", String(next));
    return next;
  }

  bumpTrustListSerial(): number {
    const next = Number(this.meta("trust_list_serial") ?? "0") + 1;
    this.setMeta("trust_list_serial", String(next));
    return next;
  }

  logEntries(): LogEntry[] {
    const rows = this.db.prepare("SELECT entry FROM log_entries ORDER BY seq").all() as unknown as { entry: string }[];
    return rows.map((row) => JSON.parse(row.entry) as LogEntry);
  }

  appendLog(entry: LogEntry): void {
    this.db.prepare("INSERT INTO log_entries(entry) VALUES(?)").run(JSON.stringify(entry));
  }

  putAnchor(anchor: VcAnchor): VcAnchor {
    this.db.prepare("INSERT OR IGNORE INTO anchors(vc_hash, record) VALUES(?, ?)").run(anchor.vc_hash, JSON.stringify(anchor));
    return this.getAnchor(anchor.vc_hash) ?? anchor;
  }

  getAnchor(vcHash: string): VcAnchor | null {
    const row = this.db.prepare("SELECT record FROM anchors WHERE vc_hash = ?").get(vcHash) as unknown as { record: string } | undefined;
    return row === undefined ? null : (JSON.parse(row.record) as VcAnchor);
  }

  anchors(): VcAnchor[] {
    const rows = this.db.prepare("SELECT record FROM anchors ORDER BY rowid").all() as unknown as { record: string }[];
    return rows.map((row) => JSON.parse(row.record) as VcAnchor);
  }

  putSnapshot(record: StoredSnapshot): { stored: boolean; reason: string | null } {
    return this.atomic(() => {
      const reason = snapshotRefusal(this.snapshots(), record);
      if (reason !== null) return { stored: false, reason };
      this.db
        .prepare("INSERT OR IGNORE INTO snapshots(snapshot_id, record) VALUES(?, ?)")
        .run(record.snapshot_id, JSON.stringify(record));
      return { stored: true, reason: null };
    });
  }

  getSnapshot(id: string): StoredSnapshot | null {
    const row = this.db.prepare("SELECT record FROM snapshots WHERE snapshot_id = ?").get(id) as unknown as { record: string } | undefined;
    return row === undefined ? null : (JSON.parse(row.record) as StoredSnapshot);
  }

  snapshots(): StoredSnapshot[] {
    const rows = this.db.prepare("SELECT record FROM snapshots ORDER BY rowid").all() as unknown as { record: string }[];
    return rows.map((row) => JSON.parse(row.record) as StoredSnapshot);
  }

  /**
   * One SQLite transaction around the body: `BEGIN IMMEDIATE` takes the write lock up front, `COMMIT` on the way out,
   * `ROLLBACK` when the body throws.
   *
   * SQLite serializing its writes is not the same as the body being atomic: without the rollback, a statement the
   * body ran before it threw stays written, and a caller told "nothing was written" would be wrong (aggressive review
   * of `cfe9e7a`, claim 2). A nested call joins the transaction it is already in rather than opening a second one,
   * which SQLite refuses.
   */
  transaction<T>(body: () => T): T {
    if (this.transactionDepth > 0) return body();
    this.transactionDepth += 1;
    try {
      this.db.exec("BEGIN IMMEDIATE");
      const result = body();
      if (result instanceof Promise) {
        throw new PassportError(
          "a registry transaction body is synchronous: a promise would return before the write it describes, and a rollback could not undo what had not happened yet",
        );
      }
      this.db.exec("COMMIT");
      return result;
    } catch (error) {
      try {
        this.db.exec("ROLLBACK");
      } catch {
        // A body that failed before opening anything has nothing to roll back.
      }
      throw error;
    } finally {
      this.transactionDepth -= 1;
    }
  }

  private transactionDepth = 0;

  register(input: {
    did: string;
    kind: RegistryKind;
    issuerRole?: IssuerRole | null;
    passportHash: string;
    credentialsHash: string;
    c1Credential: string;
    didDocument: DidDocument;
    possession?: string | null;
    now?: Date;
    /**
     * The credentials hash of the record this registration was authorised against, or null when
     * there was none. The write lands only if the record is still that one: a possession check
     * made against one state must not authorise a write onto another (SECURITY-REVIEW-CRYPTO-STATE 4).
     * Omitted means unconditional, for trusted in-process callers.
     */
    expectedPrevious?: string | null;
  }): RegistryRecord {
    const existing = this.get(input.did);
    assertExpectedPrevious(input, existing);
    if (existing?.deactivated) {
      throw new PassportError(
        `${input.did} is deactivated: deactivation is final, so this DID cannot register again`,
      );
    }
    return this.atomic(() => this.registerLocked(input));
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
    const existing = this.get(input.did);
    const index = this.reserveLocked(input.did, input.now ?? new Date());
    this.db
      .prepare(
        `INSERT INTO records(did, kind, issuer_role, registered_at, passport_hash, c1_credential,
                             did_document, status_list_index, revoked, revoked_at, revoked_reason,
                             revoked_authority, deactivated, deactivated_at, deactivated_reason,
                             credentials_hash, home_registry, possession, layers)
         VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(did) DO UPDATE SET
           kind = excluded.kind,
           issuer_role = excluded.issuer_role,
           registered_at = excluded.registered_at,
           passport_hash = excluded.passport_hash,
           c1_credential = excluded.c1_credential,
           did_document = excluded.did_document,
           credentials_hash = excluded.credentials_hash,
           home_registry = excluded.home_registry,
           possession = excluded.possession,
           layers = COALESCE(excluded.layers, records.layers)`,
      )
      .run(
        input.did,
        input.kind,
        input.issuerRole ?? existing?.issuer_role ?? null,
        (input.now ?? new Date()).toISOString(),
        input.passportHash,
        input.c1Credential,
        JSON.stringify(input.didDocument),
        index,
        existing?.revoked ? 1 : 0,
        existing?.revoked_at ?? null,
        existing?.revoked_reason ?? null,
        existing?.revoked_authority ?? null,
        existing?.deactivated ? 1 : 0,
        existing?.deactivated_at ?? null,
        existing?.deactivated_reason ?? null,
        input.credentialsHash,
        this.registryDid,
        input.possession ?? null,
        input.layers === undefined || input.layers.length === 0 ? null : JSON.stringify(input.layers),
      );
    const record = this.get(input.did) as RegistryRecord;
    this.appendLog({
      type: "registration",
      registry: this.registryDid,
      did: record.did,
      at: record.registered_at,
      kind: record.kind,
      home_registry: record.home_registry,
      passport_hash: record.passport_hash,
      credentials_hash: record.credentials_hash,
      status_list_index: record.status_list_index,
      ...(recoveryUse(input.c1Credential) !== null ? { recovery: recoveryUse(input.c1Credential) as RecoveryUse } : {}),
    });
    return record;
  }

  revoke(did: string, reason: string, now: Date = new Date(), authority: RegistryRecord["revoked_authority"] = null): RegistryRecord {
    return this.atomic(() => {
      const existing = this.get(did);
      if (!existing) throw new PassportError(`${did} is not registered`);
      this.db
        .prepare("UPDATE records SET revoked = 1, revoked_at = ?, revoked_reason = ?, revoked_authority = ? WHERE did = ?")
        .run(now.toISOString(), reason, authority, did);
      this.appendLog({ type: "revocation", registry: this.registryDid, did, at: now.toISOString(), reason, authority });
      return this.get(did) as RegistryRecord;
    });
  }

  suspend(did: string, input: { reason: string; authority: string; now?: Date }): RegistryRecord {
    return this.atomic(() => {
      const existing = this.get(did);
      if (!existing) throw new PassportError(`${did} is not registered`);
      if (existing.deactivated) throw new PassportError(`${did} is deactivated: a sanction on an agent out of circulation is not a suspension`);
      if (existing.revoked) throw new PassportError(`${did} is revoked: a suspension of a revoked record says nothing a verifier can act on`);
      if (existing.sanction?.suspended === true) {
        throw new PassportError(`${did} was suspended at ${existing.sanction.since} by ${existing.sanction.authority} and has not been lifted`);
      }
      const at = (input.now ?? new Date()).toISOString();
      this.db
        .prepare(
          "UPDATE records SET sanction_suspended = 1, sanction_since = ?, sanction_reason = ?, sanction_authority = ?, sanction_lifted_at = NULL, sanction_lifted_by = NULL, sanction_lifted_on = NULL WHERE did = ?",
        )
        .run(at, input.reason, input.authority, did);
      this.appendLog({ type: "sanction-suspension", registry: this.registryDid, did, at, reason: input.reason });
      return this.get(did) as RegistryRecord;
    });
  }

  liftSuspension(did: string, input: { by: string; basis: SanctionLiftBasis; now?: Date }): RegistryRecord {
    return this.atomic(() => {
      const existing = this.get(did);
      if (!existing) throw new PassportError(`${did} is not registered`);
      if (existing.sanction?.suspended !== true) throw new PassportError(`${did} is not suspended: there is nothing to lift`);
      const at = (input.now ?? new Date()).toISOString();
      this.db
        .prepare("UPDATE records SET sanction_suspended = 0, sanction_lifted_at = ?, sanction_lifted_by = ?, sanction_lifted_on = ? WHERE did = ?")
        .run(at, input.by, input.basis, did);
      this.appendLog({ type: "sanction-lift", registry: this.registryDid, did, at, reason: `${input.basis} by ${input.by}` });
      return this.get(did) as RegistryRecord;
    });
  }

  mtpPeriod(did: string): string | null {
    const row = this.db.prepare("SELECT mtp_period AS period FROM records WHERE did = ?").get(did) as { period: string | null } | undefined;
    return row?.period ?? null;
  }

  setMtpPeriod(did: string, period: string, now: Date = new Date()): RegistryRecord {
    return this.atomic(() => {
      const existing = this.get(did);
      if (!existing) throw new PassportError(`${did} is not registered`);
      this.db.prepare("UPDATE records SET mtp_period = ? WHERE did = ?").run(period, did);
      this.appendLog({ type: "mtp-report", registry: this.registryDid, did, at: now.toISOString(), reason: period });
      return this.get(did) as RegistryRecord;
    });
  }

  reservedIndexes(): number[] {
    const rows = this.db
      .prepare(
        "SELECT status_list_index AS idx FROM records UNION SELECT status_list_index AS idx FROM reservations",
      )
      .all() as unknown as { idx: number }[];
    return rows.map((row) => Number(row.idx));
  }

  reservations(): { did: string; index: number; reserved_at: string | null }[] {
    const rows = this.db
      .prepare("SELECT did, status_list_index AS idx, reserved_at FROM reservations ORDER BY status_list_index")
      .all() as unknown as { did: string; idx: number; reserved_at: string | null }[];
    return rows.map((row) => ({ did: row.did, index: Number(row.idx), reserved_at: row.reserved_at ?? null }));
  }

  nextIndex(): number {
    return Number(this.meta("next_index") ?? "0");
  }

  captureCheckpointState(): CheckpointSnapshot {
    return this.atomic(() => ({
      registry_did: this.registryDid,
      next_index: this.nextIndex(),
      records: this.all(),
      reservations: this.reservations(),
      log: this.logEntries(),
      anchors: this.anchors(),
      snapshots: this.snapshots(),
    }));
  }

  reservedCount(): number {
    // A DID that registered after reserving holds both, and counting it twice made the list look
    // fuller than it is (SECURITY-REVIEW-CRYPTO-STATE 7).
    const row = this.db
      .prepare(
        "SELECT (SELECT count(*) FROM records) + (SELECT count(*) FROM reservations WHERE did NOT IN (SELECT did FROM records)) AS n",
      )
      .get() as { n: number } | undefined;
    return Number(row?.n ?? 0);
  }

  /**
   * Read-modify-write over three statements, so it runs inside a transaction: without one, two
   * processes can read the same `next_index`, and the UNIQUE constraint on the reservations table
   * turns that into a 500 instead of a queue (SECURITY-REVIEW 8).
   */
  reserve(did: string, now: Date = new Date()): number {
    return this.atomic(() => this.reserveLocked(did, now));
  }

  /** The reservation, inside a transaction the caller already opened. */
  private reserveLocked(did: string, now: Date): number {
    const existing = this.get(did);
    if (existing) return existing.status_list_index;
    const held = this.db
      .prepare("SELECT status_list_index FROM reservations WHERE did = ?")
      .get(did) as { status_list_index: number } | undefined;
    if (held) return held.status_list_index;
    const index = Number(this.meta("next_index") ?? "0");
    this.setMeta("next_index", String(index + 1));
    this.db
      .prepare("INSERT INTO reservations(did, status_list_index, reserved_at) VALUES(?, ?, ?)")
      .run(did, index, now.toISOString());
    return index;
  }

  releaseStaleReservations(cutoff: Date): number {
    const stale = this.db
      .prepare(
        "SELECT did FROM reservations WHERE reserved_at IS NOT NULL AND reserved_at <= ? AND did NOT IN (SELECT did FROM records)",
      )
      .all(cutoff.toISOString()) as { did: string }[];
    const drop = this.db.prepare("DELETE FROM reservations WHERE did = ?");
    for (const row of stale) drop.run(row.did);
    return stale.length;
  }

  releaseReservation(did: string): boolean {
    if (this.get(did)) return false;
    const result = this.db.prepare("DELETE FROM reservations WHERE did = ?").run(did);
    return Number(result.changes ?? 0) > 0;
  }

  reservedIndex(did: string): number | null {
    const existing = this.get(did);
    if (existing) return existing.status_list_index;
    const held = this.db
      .prepare("SELECT status_list_index FROM reservations WHERE did = ?")
      .get(did) as { status_list_index: number } | undefined;
    return held?.status_list_index ?? null;
  }

  deactivate(did: string, reason: string, now: Date = new Date()): RegistryRecord {
    return this.atomic(() => {
      const existing = this.get(did);
      if (!existing) throw new PassportError(`${did} is not registered`);
      if (!existing.deactivated) {
        this.db
          .prepare("UPDATE records SET deactivated = 1, deactivated_at = ?, deactivated_reason = ? WHERE did = ?")
          .run(now.toISOString(), reason, did);
        this.appendLog({ type: "deactivation", registry: this.registryDid, did, at: now.toISOString(), reason });
      }
      return this.get(did) as RegistryRecord;
    });
  }

  close(): void {
    this.db.close();
  }
}
