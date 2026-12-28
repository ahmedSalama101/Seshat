// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Publishing a schema document through the gate, and what the gate refuses (SPEC §12.65, R-073).
 *
 * §12.65 made the count a fact. These tests hold the publish path: the digest the change approves is the digest of
 * the bytes written, the `$id` it names is the `$id` in the document, the version it replaces is the version on
 * disk, and a change short of the share writes nothing at all. The tree check is held the same way: a document
 * nobody approved is named, and the ones that predate the rule are accounted for by the baseline rather than
 * quietly passed.
 */

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  attestSchemaChange,
  baselineDrift,
  baselineFor,
  writeBaseline,
  generateAgentIdentity,
  issueSchemaChange,
  changeRecords,
  publishSchemaDocument,
  sha3_256Hex,
  verifySchemaTree,
  type BaselineEntry,
  type Population,
  type SchemaChange,
} from "../src/index.js";

const NOW = new Date("2026-12-26T05:00:00.000Z");

function signerOf(identity: ReturnType<typeof generateAgentIdentity>) {
  return {
    did: identity.did,
    keyId: `${identity.did}#${identity.keys.verification.keyId}`,
    privateKeyJwk: identity.keys.verification.privateKeyJwk as Record<string, unknown>,
  };
}

const STEWARDS = Array.from({ length: 10 }, () => generateAgentIdentity());
const POPULATION: Population = {
  did: `did:seshat:${"d".repeat(64)}`,
  name: "the schema stewards",
  members: STEWARDS.map((identity) => identity.did),
};
const PROPOSER = generateAgentIdentity();

function documentOf(id: string, extra: Record<string, unknown> = {}): string {
  return `${JSON.stringify({ $schema: "https://json-schema.org/draft/2020-12/schema", $id: id, type: "object", ...extra }, null, 2)}\n`;
}

function tree(): string {
  const root = mkdtempSync(join(tmpdir(), "seshat-schemas-"));
  mkdirSync(join(root, "registry", "v1.1"), { recursive: true });
  return root;
}

interface Fixture {
  root: string;
  document: string;
  change: SchemaChange;
  changeJws: string;
  resolveKey: (approver: string, keyId: string) => Record<string, unknown> | null;
}

/** A change over `document`, approved by `approvals` of the ten stewards and signed by the proposer. */
async function fixture(options: { approvals: number; previous?: string | null; document?: string; root?: string }): Promise<Fixture> {
  const root = options.root ?? tree();
  const document = options.document ?? documentOf("urn:seshat:schema:registry:v1.1:register-request");
  const keys = new Map(
    [...STEWARDS, PROPOSER].map((identity) => [identity.did, identity.keys.verification.publicKeyJwk as Record<string, unknown>]),
  );
  const resolveKey = (approver: string) => keys.get(approver) ?? null;
  const base: SchemaChange = {
    id: "urn:seshat:schema:registry:v1.1:register-request",
    summary: "adds the proof of unique possession to the registration body",
    document: sha3_256Hex(document),
    previous: options.previous === undefined ? null : options.previous,
    proposer: PROPOSER.did,
    proposed_at: NOW.toISOString(),
  };
  const approvals = await Promise.all(
    STEWARDS.slice(0, options.approvals).map((identity) =>
      attestSchemaChange({ change: base, population: POPULATION, approver: signerOf(identity), now: NOW }),
    ),
  );
  const changeJws = await issueSchemaChange({ change: { ...base, approvals }, signer: signerOf(PROPOSER) });
  return { root, document, change: base, changeJws, resolveKey };
}

test("a change with the share publishes the document and records what it approved", async () => {
  const f = await fixture({ approvals: 8 });
  try {
    const result = await publishSchemaDocument({
      root: f.root,
      path: "registry/v1.1/register-request.schema.json",
      document: f.document,
      changeJws: f.changeJws,
      population: POPULATION,
      resolveKey: f.resolveKey,
      now: NOW,
    });
    assert.equal(result.published, true, JSON.stringify(result));
    if (!result.published) return;
    assert.equal(result.digest, sha3_256Hex(f.document));
    assert.equal(result.count.count, 8);
    const written = readFileSync(join(f.root, result.path), "utf8");
    assert.equal(written, f.document, "the bytes published are the bytes approved");
    const record = JSON.parse(readFileSync(join(f.root, result.record), "utf8")) as { document: string; jws: string };
    assert.equal(record.document, result.digest);
    assert.equal(record.jws, f.changeJws);
  } finally {
    rmSync(f.root, { recursive: true, force: true });
  }
});

test("a change short of the share writes nothing, and says how many were needed", async () => {
  const f = await fixture({ approvals: 7 });
  try {
    const result = await publishSchemaDocument({
      root: f.root,
      path: "registry/v1.1/register-request.schema.json",
      document: f.document,
      changeJws: f.changeJws,
      population: POPULATION,
      resolveKey: f.resolveKey,
      now: NOW,
    });
    assert.equal(result.published, false);
    if (result.published) return;
    assert.equal(result.refused, "change");
    assert.equal(result.count?.count, 7);
    assert.equal(result.count?.needed, 8);
    assert.match(result.errors.join(" "), /7 of 10 approved it, and 8 are needed/);
    assert.equal(existsSync(join(f.root, "registry/v1.1/register-request.schema.json")), false, "nothing was written");
  } finally {
    rmSync(f.root, { recursive: true, force: true });
  }
});

test("a change that approves other bytes, or another id, or another version, is refused", async () => {
  const f = await fixture({ approvals: 8 });
  try {
    // The change approves one document and the caller publishes another: the approval is about a document.
    const edited = `${f.document.trimEnd().slice(0, -1)},"additionalProperties":false}\n`;
    const other = await publishSchemaDocument({
      root: f.root,
      path: "registry/v1.1/register-request.schema.json",
      document: edited,
      changeJws: f.changeJws,
      population: POPULATION,
      resolveKey: f.resolveKey,
      now: NOW,
    });
    assert.equal(other.published, false);
    if (!other.published) assert.equal(other.refused, "document");

    // A document whose $id is not the one the change names.
    const wrongId = documentOf("urn:seshat:schema:registry:v1.1:something-else");
    const g = await fixture({ approvals: 8, document: wrongId, root: f.root });
    const mismatch = await publishSchemaDocument({
      root: g.root,
      path: "registry/v1.1/something-else.schema.json",
      document: wrongId,
      changeJws: g.changeJws,
      population: POPULATION,
      resolveKey: g.resolveKey,
      now: NOW,
    });
    // The change in this fixture names the register-request id, and the document says otherwise.
    assert.equal(mismatch.published, false);
    if (!mismatch.published) {
      assert.equal(mismatch.refused, "id");
      assert.match(mismatch.reason, /the document says it is urn:seshat:schema:registry:v1\.1:something-else/);
    }
  } finally {
    rmSync(f.root, { recursive: true, force: true });
  }
});

test("replacing a document names the version it replaces, and an unaccounted document cannot be replaced silently", async () => {
  const root = tree();
  const path = "registry/v1.1/register-request.schema.json";
  const first = documentOf("urn:seshat:schema:registry:v1.1:register-request", { title: "first" });
  writeFileSync(join(root, path), first);
  try {
    // The change says it replaces nothing, and the disk holds a document: refused.
    const noPrevious = await fixture({ approvals: 8, root });
    const wrong = await publishSchemaDocument({
      root,
      path,
      document: noPrevious.document,
      changeJws: noPrevious.changeJws,
      population: POPULATION,
      resolveKey: noPrevious.resolveKey,
      now: NOW,
    });
    assert.equal(wrong.published, false);
    if (!wrong.published) {
      assert.equal(wrong.refused, "previous");
      assert.match(wrong.reason, /the change replaces nothing, and the document on disk is urn:seshat:schema:registry:v1\.1:register-request/);
    }

    // The change names the version it replaces, and the document on disk is in the baseline: published.
    const baseline: BaselineEntry[] = [
      { id: "urn:seshat:schema:registry:v1.1:register-request", document: sha3_256Hex(first), origin: "pre-rule", since: NOW.toISOString() },
    ];
    const next = await fixture({ approvals: 8, root, previous: "urn:seshat:schema:registry:v1.1:register-request" });
    const published = await publishSchemaDocument({
      root,
      path,
      document: next.document,
      changeJws: next.changeJws,
      population: POPULATION,
      resolveKey: next.resolveKey,
      baseline,
      now: NOW,
    });
    assert.equal(published.published, true, JSON.stringify(published));
    assert.equal(readFileSync(join(root, path), "utf8"), next.document);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("the tree check names a document nobody approved, and accounts for the ones that predate the rule", async () => {
  const f = await fixture({ approvals: 8 });
  try {
    const approvedPath = join(f.root, "registry/v1.1/register-request.schema.json");
    const published = await publishSchemaDocument({
      root: f.root,
      path: "registry/v1.1/register-request.schema.json",
      document: f.document,
      changeJws: f.changeJws,
      population: POPULATION,
      resolveKey: f.resolveKey,
      now: NOW,
    });
    assert.equal(published.published, true);

    // A document that predates the rule, named in the baseline.
    const legacy = documentOf("urn:seshat:schema:registry:v1.0:registry-record");
    mkdirSync(join(f.root, "registry/v1.0"), { recursive: true });
    writeFileSync(join(f.root, "registry/v1.0/registry-record.schema.json"), legacy);
    const baseline: BaselineEntry[] = [
      { id: "urn:seshat:schema:registry:v1.0:registry-record", document: sha3_256Hex(legacy), origin: "pre-rule", since: NOW.toISOString() },
    ];
    const covered = await verifySchemaTree({ root: f.root, baseline, resolveKey: f.resolveKey });
    assert.equal(covered.ok, true, JSON.stringify(covered));
    assert.equal(covered.approved.length, 1);
    assert.equal(covered.pre_governance.length, 1);

    // And one that is neither: the tree check is what makes a hand edit visible.
    writeFileSync(join(f.root, "registry/v1.1/inserted-by-hand.schema.json"), documentOf("urn:seshat:schema:registry:v1.1:inserted"));
    const found = await verifySchemaTree({ root: f.root, baseline, resolveKey: f.resolveKey });
    assert.equal(found.ok, false);
    assert.deepEqual(
      found.unapproved.map((entry) => entry.path),
      [join("registry/v1.1/inserted-by-hand.schema.json")],
    );
    assert.equal(readFileSync(approvedPath, "utf8"), f.document);
  } finally {
    rmSync(f.root, { recursive: true, force: true });
  }
});

test("the baseline is generated from the tree, and a hand edit to a schema is a drift the build can see", async () => {
  const root = tree();
  try {
    const path = join(root, "registry", "v1.1", "record.schema.json");
    const document = JSON.stringify({ $id: "urn:seshat:schema:registry:v1.1:record", type: "object" }, null, 2);
    writeFileSync(path, document);
    const digest = sha3_256Hex(document);

    // A document is adopted by digest, never by the tool's own judgement: this one is named as genuinely pre-rule.
    const generated = await baselineFor(root, { adopt: [digest] });
    assert.deepEqual(generated.map((entry) => entry.document), [digest]);
    assert.equal(generated[0]?.id, "urn:seshat:schema:registry:v1.1:record");
    writeFileSync(
      join(root, "GOVERNANCE-BASELINE.json"),
      `${JSON.stringify({ documents: generated }, null, 2)}\n`,
    );
    assert.equal((await baselineDrift({ root })).ok, true, "the tree it was generated from is accounted for");

    // Regenerating keeps the date it already recorded: a date that moves on every write is a date that means nothing.
    const again = await baselineFor(root);
    assert.equal(again[0]?.since, "2026-12-26T00:00:00.000Z", "the date is the rule's, not the tool's");
    assert.equal(again[0]?.origin, "pre-rule", "nothing approves this document, so the baseline must not say anything does");

    // One byte appended to the document: the baseline no longer names it, and the tree holds a document nobody
    // approved. That is the hand edit this check exists to catch.
    writeFileSync(path, `${document}\n`);
    const drift = await baselineDrift({ root });
    assert.equal(drift.ok, false);
    assert.equal(drift.uncovered.length, 1);
    assert.equal(drift.stale.length, 1, "the entry for the bytes that were there is stale");
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("a baseline entry that names the wrong id is drift, not a pass", async () => {
  const root = tree();
  try {
    const path = join(root, "registry", "v1.1", "record.schema.json");
    const document = JSON.stringify({ $id: "urn:seshat:schema:registry:v1.1:record" });
    writeFileSync(path, document);
    const digest = sha3_256Hex(document);
    const wrong: BaselineEntry[] = [{ id: "urn:seshat:schema:registry:v1.0:record", document: digest, origin: "pre-rule", since: NOW.toISOString() }];
    const drift = await baselineDrift({ root, baseline: wrong });
    assert.equal(drift.ok, false);
    assert.deepEqual(drift.mismatched, [
      { document: digest, baseline_id: "urn:seshat:schema:registry:v1.0:record", document_id: "urn:seshat:schema:registry:v1.1:record" },
    ]);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("the shipped baseline accounts for the shipped tree, and every one of its entries says how it got there", async () => {
  // The tree in this repository, not a fixture: the file that ships has to describe the documents that ship with it.
  const shipped = join(process.cwd(), "docs", "schemas");
  const drift = await baselineDrift({ root: shipped });
  assert.equal(drift.ok, true, JSON.stringify(drift));
  const documents = JSON.parse(readFileSync(join(shipped, "GOVERNANCE-BASELINE.json"), "utf8")) as { documents: BaselineEntry[] };
  assert.equal(documents.documents.length > 0, true, "the shipped baseline is empty, so it accounts for nothing");
  for (const entry of documents.documents) {
    assert.match(entry.document, /^[0-9a-f]{64}$/);
    assert.match(entry.since, /^\d{4}-\d{2}-\d{2}T/);
    assert.equal(entry.origin, "pre-rule", "nothing in this tree approves these documents, and the baseline must not say anything does");
  }
});

test("a document a change record approves is marked approved, and a baseline entry that claims one without a record is drift", async () => {
  const root = tree();
  try {
    const f = await fixture({ approvals: 8, root });
    const result = await publishSchemaDocument({
      root,
      path: "registry/v1.1/register-request.schema.json",
      document: f.document,
      changeJws: f.changeJws,
      population: POPULATION,
      resolveKey: f.resolveKey,
      now: NOW,
    });
    assert.equal(result.published, true, JSON.stringify(result));
    const entries = await baselineFor(root, { resolveKey: f.resolveKey });
    const entry = entries.find((candidate) => candidate.document === sha3_256Hex(f.document));
    assert.equal(entry?.origin, "approved", "the change record approves these bytes, so the baseline says so");

    // The record is the approval: an entry that says approved with no record behind it covers nothing.
    rmSync(join(root, "CHANGES"), { recursive: true, force: true });
    writeFileSync(join(root, "GOVERNANCE-BASELINE.json"), `${JSON.stringify({ documents: entries }, null, 2)}\n`);
    const drift = await baselineDrift({ root, resolveKey: f.resolveKey });
    assert.equal(drift.ok, false);
    assert.equal(drift.unbacked.length, 1);
    assert.equal(drift.uncovered.length, 1, "and the document is not covered by a claim with nothing behind it");
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("a record whose signature does not verify is not an approval, whatever it says about itself", async () => {
  const root = tree();
  try {
    const document = JSON.stringify({ $id: "urn:seshat:schema:registry:v1.1:record" });
    writeFileSync(join(root, "registry", "v1.1", "record.schema.json"), document);
    const digest = sha3_256Hex(document);
    mkdirSync(join(root, "CHANGES"), { recursive: true });
    // Exactly the shape a record has, and a JWS nobody signed. Before this check it was read as an approval.
    writeFileSync(
      join(root, "CHANGES", `${digest}.json`),
      `${JSON.stringify({ id: "urn:seshat:schema:registry:v1.1:record", document: digest, previous: null, jws: "not-a-jws-nobody-signed-this", published_at: NOW.toISOString() }, null, 2)}\n`,
    );
    const verdict = await verifySchemaTree({ root, resolveKey: () => null });
    assert.equal(verdict.approved.length, 0, "a record that does not verify approves nothing");
    assert.equal(verdict.unverified.length, 1);
    assert.equal(verdict.unapproved.length, 1);
    assert.equal(verdict.ok, false);

    // And with no resolver at all it is not read as a pass either: an unchecked signature is not a checked one.
    const unchecked = await verifySchemaTree({ root });
    assert.equal(unchecked.approved.length, 0);
    assert.match(unchecked.unverified[0]?.reason ?? "", /no key resolver was given/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("the generator does not adopt a document it has not been told to, so running the tool cannot bless a new one", async () => {
  const root = tree();
  try {
    const legacy = JSON.stringify({ $id: "urn:seshat:schema:registry:v1.0:registry-record" });
    mkdirSync(join(root, "registry", "v1.0"), { recursive: true });
    writeFileSync(join(root, "registry", "v1.0", "registry-record.schema.json"), legacy);
    const first = await baselineFor(root, { adopt: [sha3_256Hex(legacy)] });
    writeBaseline(root, first);
    assert.equal((await baselineDrift({ root })).ok, true);

    // A document that appears after the rule: not approved, and not in the baseline. The tool will not add it by
    // itself, so the check keeps failing until somebody adopts it by digest or publishes it through a change record.
    const fresh = JSON.stringify({ $id: "urn:seshat:schema:registry:v1.1:record" });
    mkdirSync(join(root, "registry", "v1.1"), { recursive: true });
    writeFileSync(join(root, "registry", "v1.1", "record.schema.json"), fresh);
    const digest = sha3_256Hex(fresh);
    assert.equal((await baselineFor(root)).some((entry) => entry.document === digest), false);
    writeBaseline(root, await baselineFor(root));
    const drift = await baselineDrift({ root });
    assert.equal(drift.ok, false);
    assert.equal(drift.uncovered.length, 1);

    // Named explicitly, it is adopted, and then the tree is accounted for again.
    const adopted = await baselineFor(root, { adopt: [digest] });
    assert.equal(adopted.some((entry) => entry.document === digest), true);
    writeBaseline(root, adopted);
    assert.equal((await baselineDrift({ root })).ok, true);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("the command publishes through the gate, and refuses a change short of the share", async () => {
  const root = tree();
  try {
    const cli = join(process.cwd(), "dist", "src", "cli.js");
    const keys = new Map(
      [...STEWARDS, PROPOSER].map((identity) => [
        `${identity.did}#${identity.keys.verification.keyId}`,
        identity.keys.verification.publicKeyJwk as Record<string, unknown>,
      ]),
    );
    const scratch = mkdtempSync(join(tmpdir(), "seshat-schema-cli-"));
    writeFileSync(join(scratch, "keys.json"), JSON.stringify(Object.fromEntries(keys)));
    writeFileSync(join(scratch, "population.json"), JSON.stringify(POPULATION));

    const run = (options: { approvals: number; document: string; changeJws: string }) => {
      writeFileSync(join(scratch, "document.json"), options.document);
      writeFileSync(join(scratch, "change.jws"), options.changeJws);
      const result = spawnSync(
        process.execPath,
        [
          cli,
          "schema",
          "publish",
          "--dir",
          root,
          "--path",
          "registry/v1.1/register-request.schema.json",
          "--document",
          join(scratch, "document.json"),
          "--change",
          join(scratch, "change.jws"),
          "--population",
          join(scratch, "population.json"),
          "--keys",
          join(scratch, "keys.json"),
        ],
        { encoding: "utf8", timeout: 30_000 },
      );
      // A child that never returns would otherwise be killed by the runner's 45-second per-test timeout while
      // the file's output is still buffered, which is a failure with no name and no line in the log. The child
      // gets its own bound, so a stall is reported as the stall it is. On a loaded CI runner this is the one
      // synchronous child in this file, and it is the only place the file can block without emitting a test.
      if (result.error !== undefined) {
        const code = (result.error as NodeJS.ErrnoException).code ?? result.error.message;
        throw new Error(`the schema CLI did not finish within 30s (${code}); the run was killed before it could answer`);
      }
      return { status: result.status, out: `${result.stdout}${result.stderr}` };
    };

    const short = await fixture({ approvals: 5, root });
    const refused = run({ approvals: 5, document: short.document, changeJws: short.changeJws });
    assert.equal(refused.status, 1, refused.out);
    assert.match(refused.out, /"published": false/);
    assert.equal(existsSync(join(root, "registry", "v1.1", "register-request.schema.json")), false, "a refusal writes nothing");

    const full = await fixture({ approvals: 8, root });
    const published = run({ approvals: 8, document: full.document, changeJws: full.changeJws });
    assert.equal(published.status, 0, published.out);
    assert.match(published.out, /"published": true/);
    assert.equal(readFileSync(join(root, "registry", "v1.1", "register-request.schema.json"), "utf8"), full.document);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("a published document, its record and the approvers' keys make the check pass", async () => {
  // The workflow SPEC describes, end to end: publish, then record the baseline with the keys, then check. A publish
  // that left the check red with no reason a reader could act on is the thing this holds (review N1).
  const root = tree();
  try {
    const f = await fixture({ approvals: 8, root });
    const published = await publishSchemaDocument({
      root,
      path: "registry/v1.1/register-request.schema.json",
      document: f.document,
      changeJws: f.changeJws,
      population: POPULATION,
      resolveKey: f.resolveKey,
      now: NOW,
    });
    assert.equal(published.published, true, JSON.stringify(published));

    // Without the keys the record cannot be checked, and the check says so rather than passing it.
    writeBaseline(root, await baselineFor(root));
    const blind = await baselineDrift({ root });
    assert.equal(blind.ok, false);
    assert.match(blind.unverified[0]?.reason ?? "", /no key resolver was given/);

    // With the keys published beside the records, the same tree is accounted for.
    const keys = Object.fromEntries(
      [...STEWARDS, PROPOSER].map((identity) => [
        `${identity.did}#${identity.keys.verification.keyId}`,
        identity.keys.verification.publicKeyJwk,
      ]),
    );
    writeFileSync(join(root, "CHANGES", "KEYS.json"), JSON.stringify(keys, null, 2));
    writeBaseline(root, await baselineFor(root, { resolveKey: f.resolveKey }));
    const verdict = await baselineDrift({ root, resolveKey: f.resolveKey });
    assert.equal(verdict.ok, true, JSON.stringify(verdict));
    assert.equal(verdict.unverified.length, 0);
    const entry = JSON.parse(readFileSync(join(root, "GOVERNANCE-BASELINE.json"), "utf8")) as { documents: BaselineEntry[] };
    assert.equal(entry.documents.find((candidate) => candidate.document === sha3_256Hex(f.document))?.origin, "approved");
    // The keys file is not a record, so it approves nothing and is not reported as an approval that approves nothing.
    assert.equal(changeRecords(root).some((record) => record.document === "KEYS.json"), false);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("a digest a change record names cannot be adopted as pre-rule", async () => {
  const root = tree();
  try {
    const f = await fixture({ approvals: 8, root });
    await publishSchemaDocument({
      root,
      path: "registry/v1.1/register-request.schema.json",
      document: f.document,
      changeJws: f.changeJws,
      population: POPULATION,
      resolveKey: f.resolveKey,
      now: NOW,
    });
    await assert.rejects(
      () => baselineFor(root, { adopt: [sha3_256Hex(f.document)] }),
      /named by a change record, so it was published under the rule and cannot be adopted as pre-rule/,
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
