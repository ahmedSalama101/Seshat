// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Publishing a schema document, and refusing to publish one that nobody approved (R-073, SPEC §12.65).
 *
 * §12.65 makes the count a fact a verifier can check: a change carries its approvals, and a verifier counts them
 * against a population **it** names. What that section could not do is stop a schema from being published without
 * one: the documents in this tree are files, and a file can be written by anyone with the repository. This module
 * is the publish path, and the gate is in it rather than beside it - the digest a change approves is the digest of
 * the bytes that are written, the `$id` the change names is the `$id` in the document, and the version it replaces
 * is the version the file on disk actually is. A change that does not carry the share writes nothing.
 *
 * **The baseline, stated rather than hidden.** The documents already in this tree were published before this rule
 * existed, and a rule cannot retroactively approve them. `verifySchemaTree` therefore treats a document as covered
 * when a change record approves its digest, and as *pre-governance* when its digest is named in the baseline file
 * that ships with the tree - a list of digests, each with the version it belongs to and the date the rule took
 * effect. A document that is neither is a failure, which is the only honest answer for a file that appeared
 * without an approval and without being one of the ones that predate the rule.
 *
 * **What this does not do.** It cannot check that the population is the right one: a membership list is the DAO's
 * record, and §12.65 says so. It does not stop a maintainer with commit access from editing a schema file by hand;
 * what it does is make that edit visible as an unapproved document, because `verifySchemaTree` runs over the tree
 * and names every file it cannot account for.
 */

import { existsSync, mkdirSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { dirname, isAbsolute, join, relative, resolve } from "node:path";
import { randomBytes } from "node:crypto";
import { sha3_256Hex } from "./canonical.js";
import { verifySchemaChange, verifySchemaChangeSignature } from "./governance.js";
import type { CountVerdict, Population, SchemaChange } from "./governance.js";
import { withRegistryDirectoryLock } from "./registry-lock.js";

/** What a schema change record is stored as: one JSON file per published document, named by its digest. */
export interface SchemaChangeRecord {
  /** The document's `$id`, as the change named it. */
  id: string;
  /** The sha3-256 of the document's bytes, which is what the approval is about. */
  document: string;
  /** The version it replaced, or null for the first. */
  previous: string | null;
  /** The signed change, carrying its approvals. */
  jws: string;
  /** When it was published, RFC 3339. */
  published_at: string;
}

export interface PublishOptions {
  /** The schema tree's root, e.g. `docs/schemas`. */
  root: string;
  /** The document's path, absolute or relative to the root. */
  path: string;
  /** The bytes to publish. */
  document: string;
  /** The signed change, carrying the approvals that approved it. */
  changeJws: string;
  /** The population the verifier recognises. Never read from the change. */
  population: Population;
  /** The key for an approver's `kid`, resolved by the caller. Never fetched here. */
  resolveKey: (approver: string, keyId: string) => Record<string, unknown> | null;
  /** The share required. Defaults to the charter's 75%. */
  threshold?: number;
  /** The baseline of documents published before the rule, by digest. Defaults to the tree's own file. */
  baseline?: BaselineEntry[];
  now?: Date;
}

export interface PublishRefusal {
  published: false;
  /** Which check refused it, in the order the checks run. */
  refused: "change" | "document" | "id" | "previous" | "baseline" | "path";
  reason: string;
  errors: string[];
  change: SchemaChange | null;
  count: CountVerdict | null;
}

export interface PublishSuccess {
  published: true;
  path: string;
  digest: string;
  change: SchemaChange;
  count: CountVerdict;
  record: string;
}

export interface BaselineEntry {
  /** The document's `$id`. */
  id: string;
  /** The sha3-256 of the document's bytes. */
  document: string;
  /**
   * How this document came to be in the tree, which is the one thing the baseline must not overstate.
   *
   * `pre-rule`: it was published before this rule existed. The maintainer accepted it as it stands on the date the
   * rule took effect; that is an act of acceptance and **not a signature by anyone over the document**, and the
   * baseline says so rather than dressing thirteen unapproved documents as thirteen approved ones.
   * `approved`: a change record in `CHANGES/` carries the approvals for exactly these bytes.
   */
  origin: "pre-rule" | "approved";
  /** When the rule took effect, RFC 3339. For a `pre-rule` entry that is also the date it was accepted as it stands. */
  since: string;
}

/** Where the baseline lives, relative to the tree's root. */
export const SCHEMA_BASELINE_FILE = "GOVERNANCE-BASELINE.json";

/** Where change records live, relative to the tree's root. */
export const SCHEMA_CHANGES_DIR = "CHANGES";

/**
 * Where the approvers' public keys live, relative to the change records.
 *
 * A record's signature cannot be checked without a key, and a check that cannot check a signature is a check that
 * reports every record as unverified - which is what made a legitimate publish go red with no reason a reader could
 * act on. The keys are public, so they are committed beside the records they verify, and both are published together.
 */
export const SCHEMA_KEYS_FILE = "KEYS.json";

/**
 * The instant this rule took effect, as a constant in the code rather than a date a tool writes (R-073, review P3).
 *
 * A `pre-rule` entry says a document was accepted as it stood on the day the rule began. If the tool that writes the
 * baseline also chose that date, then running the tool would make any document "pre-rule" by definition and the
 * baseline would be a list of approvals it granted itself. The date is fixed here, in the code a reviewer read, and a
 * `pre-rule` entry dated after it is drift.
 */
export const SCHEMA_RULE_EFFECTIVE_AT = "2026-12-26T00:00:00.000Z";

function readBaseline(root: string): BaselineEntry[] {
  const path = join(root, SCHEMA_BASELINE_FILE);
  if (!existsSync(path)) return [];
  const parsed = JSON.parse(readFileSync(path, "utf8")) as { documents?: BaselineEntry[] };
  return parsed.documents ?? [];
}

/** Write a file through a temporary beside it and a rename, so a reader sees the old bytes or the new ones. */
export function atomicWrite(path: string, contents: string): void {
  const temporary = `${path}.${randomBytes(4).toString("hex")}.tmp`;
  try {
    writeFileSync(temporary, contents);
    renameSync(temporary, path);
  } catch (error) {
    rmSync(temporary, { force: true });
    throw error;
  }
}

function documentId(document: string): string | null {
  try {
    const parsed = JSON.parse(document) as { $id?: unknown };
    return typeof parsed.$id === "string" ? parsed.$id : null;
  } catch {
    return null;
  }
}

/**
 * Publish one schema document, if the change that carries it was approved by the share the charter asks for.
 *
 * The checks run in the order that makes a refusal legible: the change verifies and carries the share, the digest
 * it approves is the digest of these bytes, the `$id` it names is the `$id` in the document, and the version it
 * replaces is the version the file on disk is. Nothing is written until all four hold.
 */
export async function publishSchemaDocument(options: PublishOptions): Promise<PublishSuccess | PublishRefusal> {
  const verdict = await verifySchemaChange({
    jws: options.changeJws,
    population: options.population,
    resolveKey: options.resolveKey,
    ...(options.threshold === undefined ? {} : { threshold: options.threshold }),
  });
  if (!verdict.valid || verdict.change === null) {
    return {
      published: false,
      refused: "change",
      reason: verdict.change === null ? "the change does not verify" : "the change does not carry the share it needs",
      errors: verdict.errors,
      change: verdict.change,
      count: verdict.count,
    };
  }
  const change = verdict.change;
  const digest = sha3_256Hex(options.document);
  if (change.document !== digest) {
    return {
      published: false,
      refused: "document",
      reason: `the change approves ${change.document}, and these bytes hash to ${digest}: an approval is about the document it names`,
      errors: [],
      change,
      count: verdict.count,
    };
  }
  const id = documentId(options.document);
  if (id === null) {
    return {
      published: false,
      refused: "id",
      reason: "the document has no $id, so there is nothing for the change's id to agree with",
      errors: [],
      change,
      count: verdict.count,
    };
  }
  if (change.id !== id) {
    return {
      published: false,
      refused: "id",
      reason: `the change publishes ${change.id}, and the document says it is ${id}`,
      errors: [],
      change,
      count: verdict.count,
    };
  }
  // The path is relative to the tree and has to stay inside it: `../` would let a publish write over a file the
  // tree does not own, which is the one thing a path taken from a caller must never do (review P6).
  const target = resolve(options.root, options.path);
  const inside = relative(options.root, target);
  if (inside === "" || inside.startsWith("..") || isAbsolute(inside)) {
    return {
      published: false,
      refused: "path",
      reason: `${JSON.stringify(options.path)} is not inside ${options.root}: a schema is published inside the tree and nowhere else`,
      errors: [],
      change,
      count: verdict.count,
    };
  }
  const current = existsSync(target) ? readFileSync(target, "utf8") : null;
  if (current !== null) {
    const currentId = documentId(current);
    if (change.previous !== currentId) {
      return {
        published: false,
        refused: "previous",
        reason: `the change replaces ${change.previous ?? "nothing"}, and the document on disk is ${currentId ?? "not a schema"}`,
        errors: [],
        change,
        count: verdict.count,
      };
    }
    const currentDigest = sha3_256Hex(current);
    const baseline = options.baseline ?? readBaseline(options.root);
    const covered =
      baseline.some((entry) => entry.document === currentDigest && entry.origin === "pre-rule") ||
      (await changeRecordVerdicts({ root: options.root, ...(options.resolveKey ? { resolveKey: options.resolveKey } : {}) })).some(
        (verdict) => verdict.verified && verdict.record.document === currentDigest,
      );
    if (!covered) {
      return {
        published: false,
        refused: "baseline",
        reason: `the document on disk (${currentDigest}) is neither approved by a change record nor in the pre-governance baseline: publishing over it would replace a document this tree cannot account for`,
        errors: [],
        change,
        count: verdict.count,
      };
    }
  } else if (change.previous !== null) {
    return {
      published: false,
      refused: "previous",
      reason: `the change replaces ${change.previous}, and there is no document at ${options.path}`,
      errors: [],
      change,
      count: verdict.count,
    };
  }

  const publishedAt = (options.now ?? new Date()).toISOString();
  const record: SchemaChangeRecord = {
    id,
    document: digest,
    previous: change.previous,
    jws: options.changeJws,
    published_at: publishedAt,
  };
  const changesDir = join(options.root, SCHEMA_CHANGES_DIR);
  const recordPath = join(changesDir, `${digest}.json`);
  // One write under the tree's own lock, each file through a temporary and a rename: a reader never sees half a
  // document, and two publishes to one tree do not interleave (review P5).
  withRegistryDirectoryLock(options.root, () => {
    mkdirSync(dirname(target), { recursive: true });
    atomicWrite(target, options.document);
    mkdirSync(changesDir, { recursive: true });
    atomicWrite(recordPath, `${JSON.stringify(record, null, 2)}\n`);
  });
  return { published: true, path: relative(options.root, target), digest, change, count: verdict.count as CountVerdict, record: relative(options.root, recordPath) };
}

/** Every change record in the tree, read from `CHANGES/`. A record that does not parse is not a record. */
export function changeRecords(root: string): SchemaChangeRecord[] {
  const dir = join(root, SCHEMA_CHANGES_DIR);
  if (!existsSync(dir)) return [];
  const records: SchemaChangeRecord[] = [];
  for (const name of readdirSync(dir).sort()) {
    if (!name.endsWith(".json")) continue;
    // The keys file is not a record: it carries no document and no change, and reading it as one would report a
    // record that approves nothing on every run.
    if (name === SCHEMA_KEYS_FILE) continue;
    try {
      const parsed = JSON.parse(readFileSync(join(dir, name), "utf8")) as SchemaChangeRecord;
      if (typeof parsed.document === "string" && typeof parsed.jws === "string") records.push(parsed);
    } catch {
      continue;
    }
  }
  return records;
}

export interface RecordVerdict {
  path: string;
  record: SchemaChangeRecord;
  /** True only when the proposer's signature verifies and the claims match the record's own fields. */
  verified: boolean;
  reason: string;
}

/**
 * Every change record in the tree, with whether it is a record at all (R-073, review P2).
 *
 * A file under `CHANGES/` that carries a `document` and a `jws` is not an approval: an approval is a signature that
 * verifies over the change, and the change's claims have to be the ones the record names. Without a key resolver the
 * signature cannot be checked, and then the record is reported unverified rather than counted - a tree that cannot
 * check a signature must not read the absence of a check as a pass.
 */
export async function changeRecordVerdicts(options: {
  root: string;
  resolveKey?: (approver: string, keyId: string) => Record<string, unknown> | null;
}): Promise<RecordVerdict[]> {
  const verdicts: RecordVerdict[] = [];
  for (const record of changeRecords(options.root)) {
    const path = join(SCHEMA_CHANGES_DIR, `${record.document}.json`);
    if (options.resolveKey === undefined) {
      verdicts.push({ path, record, verified: false, reason: "no key resolver was given, so this record's signature was not checked" });
      continue;
    }
    const signature = await verifySchemaChangeSignature({ jws: record.jws, resolveKey: options.resolveKey });
    if (!signature.valid || signature.change === null) {
      verdicts.push({ path, record, verified: false, reason: signature.errors.join("; ") || "the record's change does not verify" });
      continue;
    }
    const change = signature.change;
    if (change.document !== record.document || change.id !== record.id || (change.previous ?? null) !== (record.previous ?? null)) {
      verdicts.push({ path, record, verified: false, reason: "the record's fields are not the ones the change it carries names" });
      continue;
    }
    verdicts.push({ path, record, verified: true, reason: "" });
  }
  return verdicts;
}

/** Every schema document in the tree, by path relative to the root. `CHANGES/` and the baseline are not documents. */
export function schemaDocuments(root: string): string[] {
  const found: string[] = [];
  const walk = (dir: string): void => {
    for (const entry of readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const path = join(dir, entry.name);
      const rel = relative(root, path);
      if (entry.isDirectory()) {
        if (rel === SCHEMA_CHANGES_DIR) continue;
        walk(path);
        continue;
      }
      if (entry.name === SCHEMA_BASELINE_FILE) continue;
      if (!entry.name.endsWith(".json")) continue;
      found.push(rel);
    }
  };
  if (existsSync(root)) walk(root);
  return found;
}

export interface TreeVerdict {
  ok: boolean;
  /** Documents a verified change record approves, with the record that approves them. */
  approved: { path: string; document: string; record: string }[];
  /** Documents the baseline accounts for, because they were published before the rule. */
  pre_governance: { path: string; document: string; id: string }[];
  /** Documents this tree cannot account for: no verified approval and no pre-rule entry. */
  unapproved: { path: string; document: string }[];
  /** Change records whose document is no longer in the tree, so the record approves nothing here. */
  orphaned: { record: string; document: string }[];
  /** Records that are not approvals: a signature that does not verify, or claims that are not the record's. */
  unverified: { record: string; document: string; reason: string }[];
}

/**
 * Check the whole tree: every document is either approved by a change record whose signature verifies, or named in
 * the pre-governance baseline. This is what makes the gate a property of the tree rather than of one publish call.
 *
 * The signature check needs a key resolver and the share needs a population; this asks the first question only,
 * because a tree can answer it without the electorate, and the publish path asks the second with the population the
 * verifier names.
 */
export async function verifySchemaTree(options: {
  root: string;
  baseline?: BaselineEntry[];
  resolveKey?: (approver: string, keyId: string) => Record<string, unknown> | null;
}): Promise<TreeVerdict> {
  const baseline = options.baseline ?? readBaseline(options.root);
  const verdicts = await changeRecordVerdicts({ root: options.root, ...(options.resolveKey ? { resolveKey: options.resolveKey } : {}) });
  const verified = verdicts.filter((verdict) => verdict.verified);
  const approved: TreeVerdict["approved"] = [];
  const pre: TreeVerdict["pre_governance"] = [];
  const unapproved: TreeVerdict["unapproved"] = [];
  const seen = new Set<string>();
  for (const path of schemaDocuments(options.root)) {
    const document = sha3_256Hex(readFileSync(join(options.root, path), "utf8"));
    seen.add(document);
    const record = verified.find((verdict) => verdict.record.document === document);
    if (record !== undefined) {
      approved.push({ path, document, record: record.path });
      continue;
    }
    const base = baseline.find((entry) => entry.document === document);
    // An entry that says `approved` covers nothing on its own: the approval is the record, and a record that does not
    // verify is the drift named below.
    if (base !== undefined && base.origin === "pre-rule") {
      pre.push({ path, document, id: base.id });
      continue;
    }
    unapproved.push({ path, document });
  }
  const orphaned = verified
    .filter((verdict) => !seen.has(verdict.record.document))
    .map((verdict) => ({ record: verdict.path, document: verdict.record.document }));
  const unverified = verdicts
    .filter((verdict) => !verdict.verified)
    .map((verdict) => ({ record: verdict.path, document: verdict.record.document, reason: verdict.reason }));
  return {
    ok: unapproved.length === 0 && orphaned.length === 0 && unverified.length === 0,
    approved,
    pre_governance: pre,
    unapproved,
    orphaned,
    unverified,
  };
}

export interface BaselineDrift {
  ok: boolean;
  /** Documents the tree holds that neither a verified change record nor the baseline accounts for. */
  uncovered: { path: string; document: string }[];
  /** Baseline entries whose document is no longer anywhere in the tree. */
  stale: BaselineEntry[];
  /** Baseline entries whose `id` is not the `$id` of the document they name. */
  mismatched: { document: string; baseline_id: string; document_id: string | null }[];
  /** Entries that claim an approval and have no verified change record behind it. */
  unbacked: { document: string; id: string }[];
  /** `pre-rule` entries dated after the rule took effect: a document cannot be accepted before the rule began. */
  misdated: { document: string; id: string; since: string }[];
  /** Records in the tree that are not approvals at all. */
  unverified: { record: string; document: string; reason: string }[];
}

/**
 * The baseline this tree would be given now: every document that no change record approves, keyed by its digest.
 *
 * `since` is `SCHEMA_RULE_EFFECTIVE_AT` for every entry, because it is the date the rule took effect and not a date
 * the tool chooses: a tool that could date an entry after the rule began could call any document pre-rule, and the
 * baseline would be a list of approvals it granted itself. `origin` is decided from the tree: a document whose bytes
 * a change record whose signature verifies approves is `approved`, and every other one is `pre-rule`.
 */
export async function baselineFor(
  root: string,
  options: {
    existing?: BaselineEntry[];
    resolveKey?: (approver: string, keyId: string) => Record<string, unknown> | null;
    /** Digests the caller names as genuinely pre-rule. Nothing is added without this, or an entry already there. */
    adopt?: string[];
  } = {},
): Promise<BaselineEntry[]> {
  const verdicts = await changeRecordVerdicts({ root, ...(options.resolveKey ? { resolveKey: options.resolveKey } : {}) });
  const approved = new Set(verdicts.filter((verdict) => verdict.verified).map((verdict) => verdict.record.document));
  const named = new Set(changeRecords(root).map((record) => record.document));
  const existing = options.existing ?? readBaseline(root);
  const entries: BaselineEntry[] = [];
  for (const path of schemaDocuments(root)) {
    const text = readFileSync(join(root, path), "utf8");
    const document = sha3_256Hex(text);
    const already = existing.find((entry) => entry.document === document);
    const id = documentId(text);
    // A document the baseline does not already hold is added only when the caller names its digest: otherwise
    // running the tool would be enough to declare any new document pre-rule, which is the self-approval the constant
    // and the explicit `--write` exist to stop (review P3).
    if (already === undefined && !approved.has(document) && !(options.adopt ?? []).includes(document)) continue;
    // And a digest some change record names is never adopted as pre-rule, whatever the caller says: a document that
    // was published under the rule has an approval to check, and calling it pre-rule would be the same self-approval
    // by another road (review N3).
    if (already === undefined && (options.adopt ?? []).includes(document) && named.has(document)) {
      throw new Error(
        `${document} is named by a change record, so it was published under the rule and cannot be adopted as pre-rule: check the record's signature instead (--keys)`,
      );
    }
    entries.push({
      id: already?.id ?? id ?? path,
      document,
      // Only a record whose signature verifies makes a document `approved`. Anything else is `pre-rule`, which is the
      // weaker claim and the true one.
      origin: approved.has(document) ? "approved" : "pre-rule",
      // The date is the rule's, not the tool's: a baseline that could date an entry after the rule began could call
      // any document pre-rule, which is the self-approval this constant exists to stop (review P3).
      since: SCHEMA_RULE_EFFECTIVE_AT,
    });
  }
  return entries.sort((a, b) => a.document.localeCompare(b.document));
}

/** Write the baseline under the tree's lock, through a temporary and a rename. */
export function writeBaseline(root: string, entries: BaselineEntry[]): void {
  withRegistryDirectoryLock(root, () => {
    atomicWrite(join(root, SCHEMA_BASELINE_FILE), `${JSON.stringify({ documents: entries }, null, 2)}\n`);
  });
}

/**
 * What has drifted between the tree and its baseline: a document nobody approved and the baseline does not cover, an
 * entry that no longer names anything in the tree, an entry whose id is not the document's own, an entry that claims
 * an approval with no verified record behind it, a `pre-rule` entry dated after the rule began, and a record in the
 * tree that is not an approval at all.
 */
export async function baselineDrift(options: {
  root: string;
  baseline?: BaselineEntry[];
  resolveKey?: (approver: string, keyId: string) => Record<string, unknown> | null;
}): Promise<BaselineDrift> {
  const baseline = options.baseline ?? readBaseline(options.root);
  const tree = await verifySchemaTree({
    root: options.root,
    baseline,
    ...(options.resolveKey ? { resolveKey: options.resolveKey } : {}),
  });
  const documents = new Set(
    schemaDocuments(options.root).map((path) => sha3_256Hex(readFileSync(join(options.root, path), "utf8"))),
  );
  const stale = baseline.filter((entry) => !documents.has(entry.document));
  const mismatched: BaselineDrift["mismatched"] = [];
  for (const path of schemaDocuments(options.root)) {
    const text = readFileSync(join(options.root, path), "utf8");
    const document = sha3_256Hex(text);
    const entry = baseline.find((candidate) => candidate.document === document);
    if (entry === undefined) continue;
    const id = documentId(text);
    if (id !== entry.id) mismatched.push({ document, baseline_id: entry.id, document_id: id });
  }
  const verdicts = await changeRecordVerdicts({ root: options.root, ...(options.resolveKey ? { resolveKey: options.resolveKey } : {}) });
  const approved = new Set(verdicts.filter((verdict) => verdict.verified).map((verdict) => verdict.record.document));
  const unbacked = baseline
    .filter((entry) => entry.origin === "approved" && !approved.has(entry.document))
    .map((entry) => ({ document: entry.document, id: entry.id }));
  const misdated = baseline
    .filter((entry) => entry.origin === "pre-rule" && entry.since !== SCHEMA_RULE_EFFECTIVE_AT)
    .map((entry) => ({ document: entry.document, id: entry.id, since: entry.since }));
  return {
    ok:
      tree.unapproved.length === 0 &&
      tree.orphaned.length === 0 &&
      tree.unverified.length === 0 &&
      stale.length === 0 &&
      mismatched.length === 0 &&
      unbacked.length === 0 &&
      misdated.length === 0,
    uncovered: tree.unapproved,
    stale,
    mismatched,
    unbacked,
    misdated,
    unverified: tree.unverified,
  };
}
