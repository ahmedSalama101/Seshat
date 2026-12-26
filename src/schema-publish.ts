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

import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { sha3_256Hex } from "./canonical.js";
import { verifySchemaChange } from "./governance.js";
import type { CountVerdict, Population, SchemaChange } from "./governance.js";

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
  refused: "change" | "document" | "id" | "previous" | "baseline";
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

function readBaseline(root: string): BaselineEntry[] {
  const path = join(root, SCHEMA_BASELINE_FILE);
  if (!existsSync(path)) return [];
  const parsed = JSON.parse(readFileSync(path, "utf8")) as { documents?: BaselineEntry[] };
  return parsed.documents ?? [];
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
  const target = resolve(options.root, options.path);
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
      baseline.some((entry) => entry.document === currentDigest) ||
      changeRecords(options.root).some((record) => record.document === currentDigest);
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
  mkdirSync(dirname(target), { recursive: true });
  writeFileSync(target, options.document);
  const changesDir = join(options.root, SCHEMA_CHANGES_DIR);
  mkdirSync(changesDir, { recursive: true });
  const recordPath = join(changesDir, `${digest}.json`);
  writeFileSync(recordPath, `${JSON.stringify(record, null, 2)}\n`);
  return { published: true, path: relative(options.root, target), digest, change, count: verdict.count as CountVerdict, record: relative(options.root, recordPath) };
}

/** Every change record in the tree, read from `CHANGES/`. A record that does not parse is not a record. */
export function changeRecords(root: string): SchemaChangeRecord[] {
  const dir = join(root, SCHEMA_CHANGES_DIR);
  if (!existsSync(dir)) return [];
  const records: SchemaChangeRecord[] = [];
  for (const name of readdirSync(dir).sort()) {
    if (!name.endsWith(".json")) continue;
    try {
      const parsed = JSON.parse(readFileSync(join(dir, name), "utf8")) as SchemaChangeRecord;
      if (typeof parsed.document === "string" && typeof parsed.jws === "string") records.push(parsed);
    } catch {
      continue;
    }
  }
  return records;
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
  /** Documents a change record approves, with the record that approves them. */
  approved: { path: string; document: string; record: string }[];
  /** Documents the baseline accounts for, because they were published before the rule. */
  pre_governance: { path: string; document: string; id: string }[];
  /** Documents this tree cannot account for: no approval and not in the baseline. */
  unapproved: { path: string; document: string }[];
  /** Change records whose document is no longer in the tree, so the record approves nothing here. */
  orphaned: { record: string; document: string }[];
}

/**
 * Check the whole tree: every document is either approved by a change record or named in the pre-governance
 * baseline. This is what makes the gate a property of the tree rather than of one publish call.
 */
export function verifySchemaTree(options: { root: string; baseline?: BaselineEntry[] }): TreeVerdict {
  const baseline = options.baseline ?? readBaseline(options.root);
  const records = changeRecords(options.root);
  const approved: TreeVerdict["approved"] = [];
  const pre: TreeVerdict["pre_governance"] = [];
  const unapproved: TreeVerdict["unapproved"] = [];
  const seen = new Set<string>();
  for (const path of schemaDocuments(options.root)) {
    const document = sha3_256Hex(readFileSync(join(options.root, path), "utf8"));
    seen.add(document);
    const record = records.find((entry) => entry.document === document);
    if (record !== undefined) {
      approved.push({ path, document, record: join(SCHEMA_CHANGES_DIR, `${document}.json`) });
      continue;
    }
    const base = baseline.find((entry) => entry.document === document);
    // An entry that says `approved` covers nothing on its own: the approval is the record, and a record that is not
    // there is the drift `baselineDrift` names.
    if (base !== undefined && base.origin === "pre-rule") {
      pre.push({ path, document, id: base.id });
      continue;
    }
    unapproved.push({ path, document });
  }
  const orphaned = records
    .filter((record) => !seen.has(record.document))
    .map((record) => ({ record: join(SCHEMA_CHANGES_DIR, `${record.document}.json`), document: record.document }));
  return { ok: unapproved.length === 0 && orphaned.length === 0, approved, pre_governance: pre, unapproved, orphaned };
}

export interface BaselineDrift {
  ok: boolean;
  /** Documents the tree holds that neither a change record nor the baseline accounts for. */
  uncovered: { path: string; document: string }[];
  /** Baseline entries whose document is no longer anywhere in the tree. */
  stale: BaselineEntry[];
  /** Baseline entries whose `id` is not the `$id` of the document they name. */
  mismatched: { document: string; baseline_id: string; document_id: string | null }[];
  /** Entries that claim an approval and have no change record behind it. */
  unbacked: { document: string; id: string }[];
}

/**
 * The baseline this tree would be given now: every document that no change record approves, keyed by its digest.
 *
 * `since` is carried over from the entry already recorded for that digest, so regenerating the file is a no-op for
 * documents it already covers: a date that moves every time the file is written is a date that means nothing. A
 * document this build has never seen gets the instant it was first written into the baseline, which the caller
 * supplies so the function stays pure. `origin` is decided from the tree, not carried over: a document whose bytes a
 * change record approves is `approved`, and every other one is `pre-rule`.
 */
export function baselineFor(root: string, options: { since: string; existing?: BaselineEntry[] }): BaselineEntry[] {
  const records = changeRecords(root);
  const existing = options.existing ?? readBaseline(root);
  const entries: BaselineEntry[] = [];
  for (const path of schemaDocuments(root)) {
    const document = sha3_256Hex(readFileSync(join(root, path), "utf8"));
    const already = existing.find((entry) => entry.document === document);
    const id = documentId(readFileSync(join(root, path), "utf8"));
    entries.push({
      id: already?.id ?? id ?? path,
      document,
      origin: records.some((record) => record.document === document) ? "approved" : "pre-rule",
      since: already?.since ?? options.since,
    });
  }
  return entries.sort((a, b) => a.document.localeCompare(b.document));
}

/**
 * What has drifted between the tree and its baseline: a document nobody approved and the baseline does not cover, an
 * entry that no longer names anything in the tree, or an entry whose id is not the document's own.
 *
 * This is the check a build runs, and it is deliberately not the same question as `verifySchemaTree`: that one asks
 * whether the tree is accounted for, this one asks whether the file on disk is still the file that accounting
 * describes, so a hand edit to a schema is caught by the build rather than by a reader.
 */
export function baselineDrift(options: { root: string; baseline?: BaselineEntry[] }): BaselineDrift {
  const baseline = options.baseline ?? readBaseline(options.root);
  const tree = verifySchemaTree({ root: options.root, baseline });
  const documents = new Set(
    schemaDocuments(options.root).map((path) => sha3_256Hex(readFileSync(join(options.root, path), "utf8"))),
  );
  const stale = baseline.filter((entry) => !documents.has(entry.document));
  const mismatched: BaselineDrift["mismatched"] = [];
  for (const path of schemaDocuments(options.root)) {
    const document = sha3_256Hex(readFileSync(join(options.root, path), "utf8"));
    const entry = baseline.find((candidate) => candidate.document === document);
    if (entry === undefined) continue;
    const id = documentId(readFileSync(join(options.root, path), "utf8"));
    if (id !== entry.id) mismatched.push({ document, baseline_id: entry.id, document_id: id });
  }
  const unbacked = baseline
    .filter((entry) => entry.origin === "approved")
    .filter((entry) => !changeRecords(options.root).some((record) => record.document === entry.document))
    .map((entry) => ({ document: entry.document, id: entry.id }));
  return {
    ok:
      tree.unapproved.length === 0 &&
      tree.orphaned.length === 0 &&
      stale.length === 0 &&
      mismatched.length === 0 &&
      unbacked.length === 0,
    uncovered: tree.unapproved,
    stale,
    mismatched,
    unbacked,
  };
}
