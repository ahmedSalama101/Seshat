#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Write the schema tree's pre-governance baseline, or check that it still describes the tree (R-073, SPEC §12.65).
 *
 *   node scripts/schema-baseline.mjs            write docs/schemas/GOVERNANCE-BASELINE.json from the tree
 *   node scripts/schema-baseline.mjs --check    fail if the tree and the baseline have drifted apart
 *
 * The baseline is the list of documents that were published before the rule existed, keyed by the digest of their
 * bytes. It is generated rather than typed, because a hand-written list of digests is a list that stops matching the
 * tree the first time somebody edits a schema, and then the build passes over a document nobody approved.
 *
 * `--check` is what the build runs. It fails on a document that neither a change record nor the baseline covers, on
 * a baseline entry that no longer names anything in the tree, and on an entry whose `id` is not the document's own -
 * so a hand edit to a schema is a red build rather than a quiet change.
 */

import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { baselineDrift, baselineFor, SCHEMA_BASELINE_FILE } from "../dist/src/schema-publish.js";

const root = join(process.cwd(), "docs", "schemas");
const path = join(root, SCHEMA_BASELINE_FILE);
const check = process.argv.includes("--check");

const read = () => {
  try {
    return JSON.parse(readFileSync(path, "utf8")).documents ?? [];
  } catch {
    return [];
  }
};

if (check) {
  const drift = baselineDrift({ root });
  if (!drift.ok) {
    process.stderr.write(`${path}: the schema tree and its baseline have drifted apart\n`);
    for (const entry of drift.uncovered) {
      process.stderr.write(`  ${entry.path} (${entry.document}) is neither approved by a change record nor in the baseline\n`);
    }
    for (const entry of drift.stale) {
      process.stderr.write(`  the baseline names ${entry.id} (${entry.document}) and no document in the tree hashes to it\n`);
    }
    for (const entry of drift.mismatched) {
      process.stderr.write(`  the baseline calls ${entry.document} ${entry.baseline_id}, and the document says ${entry.document_id ?? "nothing"}\n`);
    }
    for (const entry of drift.unbacked) {
      process.stderr.write(`  the baseline says ${entry.id} (${entry.document}) was approved, and no change record approves it\n`);
    }
    process.stderr.write(
      'A document that predates the rule goes in the baseline ("node scripts/schema-baseline.mjs"); a change to a published schema goes through a change record that carries the 75% share (SPEC §12.65).\n',
    );
    process.exit(1);
  }
  process.stdout.write(`${path}: the baseline accounts for every document in the tree\n`);
  process.exit(0);
}

const existing = read();
const documents = baselineFor(root, { since: new Date().toISOString(), existing });
writeFileSync(path, `${JSON.stringify({ documents }, null, 2)}\n`);
process.stdout.write(`${path}: ${documents.length} documents\n`);
for (const entry of documents) process.stdout.write(`  ${entry.origin.padEnd(8)} ${entry.id} ${entry.document}\n`);
