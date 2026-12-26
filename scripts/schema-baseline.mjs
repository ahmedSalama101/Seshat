#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Check the schema tree against its pre-governance baseline, or write the baseline (R-073, SPEC §12.65).
 *
 *   node scripts/schema-baseline.mjs                 check (the default)
 *   node scripts/schema-baseline.mjs --write         write docs/schemas/GOVERNANCE-BASELINE.json from the tree
 *   node scripts/schema-baseline.mjs --keys <file>   resolve approvers' keys while checking (kid -> JWK, JSON)
 *
 * The baseline is the list of documents that were published before the rule existed, keyed by the digest of their
 * bytes and dated with `SCHEMA_RULE_EFFECTIVE_AT`, a constant in `src/schema-publish.ts`. It is generated rather than
 * typed, because a hand-written list of digests stops matching the tree the first time somebody edits a schema.
 *
 * **The default is the check, and the check is a regeneration.** It fails on a document that neither a verified change
 * record nor the baseline covers, on a baseline entry that no longer names anything in the tree, on an entry whose
 * `id` is not the document's own, on an entry that claims an approval with no verified record behind it, on a
 * `pre-rule` entry dated anything but the rule's date, on a record whose signature does not verify, and on a file
 * that is not byte for byte what the tree would generate now. Writing is `--write`, explicitly: a tool that rewrites
 * the baseline whenever it runs is a tool that approves whatever it finds.
 */

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { baselineDrift, baselineFor, SCHEMA_BASELINE_FILE, writeBaseline } from "../dist/src/schema-publish.js";

const root = join(process.cwd(), "docs", "schemas");
const path = join(root, SCHEMA_BASELINE_FILE);
const write = process.argv.includes("--write");
/** Digests the operator names as genuinely pre-rule: `--adopt <digest>` may be repeated. */
const adopt = process.argv.flatMap((value, index) => (value === "--adopt" && process.argv[index + 1] ? [process.argv[index + 1]] : []));
const keysIndex = process.argv.indexOf("--keys");
const keysPath = keysIndex === -1 ? null : process.argv[keysIndex + 1];

/** `{ "<kid>": { ...jwk } }` or a list of `{ kid, jwk }`, whichever the file holds. */
function resolverFor(file) {
  const parsed = JSON.parse(readFileSync(file, "utf8"));
  const byKid = new Map();
  if (Array.isArray(parsed)) {
    for (const entry of parsed) if (entry && typeof entry.kid === "string") byKid.set(entry.kid, entry.jwk ?? entry);
  } else {
    for (const [kid, jwk] of Object.entries(parsed)) byKid.set(kid, jwk);
  }
  return (_approver, kid) => byKid.get(kid) ?? null;
}

const resolveKey = keysPath === null ? undefined : resolverFor(keysPath);
const existing = (() => {
  try {
    return JSON.parse(readFileSync(path, "utf8")).documents ?? [];
  } catch {
    return [];
  }
})();

if (write) {
  let documents;
try {
  documents = await baselineFor(root, { existing, adopt, ...(resolveKey ? { resolveKey } : {}) });
} catch (error) {
  process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
  process.exit(1);
}
  writeBaseline(root, documents);
  process.stdout.write(`${path}: ${documents.length} documents\n`);
  for (const entry of documents) process.stdout.write(`  ${entry.origin.padEnd(8)} ${entry.id} ${entry.document}\n`);
  process.exit(0);
}

const drift = await baselineDrift({ root, ...(resolveKey ? { resolveKey } : {}) });
const regeneratedEntries = await baselineFor(root, { existing, adopt, ...(resolveKey ? { resolveKey } : {}) }).catch((error) => {
  process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
  process.exit(1);
});
const regenerated = `${JSON.stringify({ documents: regeneratedEntries }, null, 2)}\n`;
const shipped = (() => {
  try {
    return readFileSync(path, "utf8");
  } catch {
    return "";
  }
})();
const differs = shipped !== regenerated;

if (!drift.ok || differs) {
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
    process.stderr.write(`  the baseline says ${entry.id} (${entry.document}) was approved, and no verified change record approves it\n`);
  }
  for (const entry of drift.misdated) {
    process.stderr.write(`  the baseline calls ${entry.id} pre-rule with the date ${entry.since}, and the rule took effect at 2026-12-26T00:00:00.000Z\n`);
  }
  for (const entry of drift.unverified) {
    process.stderr.write(`  ${entry.record} is not an approval: ${entry.reason}\n`);
  }
  if (differs) {
    process.stderr.write("  the file on disk is not what this tree generates now: run node scripts/schema-baseline.mjs --write\n");
  }
  process.stderr.write(
    'A document that predates the rule goes in the baseline ("node scripts/schema-baseline.mjs --write"); a change to a published schema goes through a change record that carries the 75% share (SPEC §12.65).\n',
  );
  process.exit(1);
}
process.stdout.write(`${path}: the baseline accounts for every document in the tree\n`);
