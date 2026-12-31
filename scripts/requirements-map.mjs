// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Generate `docs/REQUIREMENTS.md` from the specification and the tests.
 *
 * The map is not written by hand, because a hand-written map is a second place for a claim to be wrong: it says
 * a requirement is guarded by a test that was renamed, or covered by a file that no longer exists, and nobody
 * notices because the sentence reads fine. This reads `docs/SPEC.md`, takes every `R-0NN` it names, finds the
 * code each one's sections point at, finds the tests that import that code or name the requirement, and writes
 * the table. `--check` compares the file on disk with what it would write, so a change to a test that moves a
 * requirement's guard fails the build until the file is regenerated.
 *
 * A requirement with no test is not a failure of this script: it is either one of the seven that wait on
 * something outside this repository (listed below with what it waits on) or it is unguarded, and an unguarded
 * requirement fails `--check`. That is the invariant the map holds.
 */

import { existsSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const specPath = join(root, "docs", "SPEC.md");
const outPath = join(root, "docs", "REQUIREMENTS.md");

/**
 * The requirements that wait on something outside this repository.
 *
 * Each one has a mechanism here and a named missing part that cannot be supplied from inside the tree. They are
 * listed rather than inferred: a requirement that quietly became unguarded should not read as "waiting".
 */
const OUTSIDE = {
  "R-037": "another operator that runs a reader: the feed, the bound and a reference relying party that reads it in a loop (src/relying-party.ts, scripts/relying-party.mjs) exist here, and whether anyone else consults it is another operator's behaviour",
  "R-038": "a council whose decision instant a reader can check: the bound runs from the record's own instant, and a reference council (src/council.ts) now dates the record at the decision and reports the gap it held it for, but no reader can tell a council that sat on a decision from one that did not",
  "R-047": "a runtime without the native proving binary and a network fetch of a larger reference string: this package vendors its string and downloads nothing",
  "R-066": "an adversary that does not reuse what the register already holds: the binding was measured against a throwaway deployment (SPEC 12.62), and what no deployment here measures is p1 against an attempt that brings a fresh source and a fresh device",
  "R-067": "a standards body that grants a DID method name: registration is not something a repository can do, and the suite and the adapter a deployment hands it (src/did-method-seshat.ts) are ready for the submission",
  "R-088": "a ledger the operator does not run: anchors are published and checkable, and nothing here makes a third party order them",
};

/**
 * The requirements whose missing part is work in this repository that has not been done.
 *
 * Separate from OUTSIDE on purpose: OUTSIDE is a part no repository can supply (a standards body, a live
 * adversary, a ledger the operator does not run), and a reader who sees the two in one list cannot tell a
 * requirement that waits on the world from one that waits on us. Both are partial; only one is anyone else's.
 */
const PENDING = {
  "R-101": "a transparent proving system whose proofs fit: the one candidate that keeps these Noir circuits (ProveKit, WHIR) was built and measured in SPEC 12.52 and refused on proof size - 404 KB against a 300 KB bar set before the run - so what is missing is not a system to try but a transparent system small enough to travel. Work here, evaluated, not adopted",
};

const SPEC = readFileSync(specPath, "utf8");

/** The specification, split into sections by their `###` headings. */
function sections() {
  const lines = SPEC.split("\n");
  const found = [];
  let heading = "(preamble)";
  let body = [];
  for (const line of lines) {
    if (line.startsWith("### ")) {
      if (body.length > 0) found.push({ heading, text: body.join("\n") });
      heading = line.slice(4).trim();
      // A requirement named in a heading is named by the section, so the heading is part of its text.
      body = [heading];
      continue;
    }
    body.push(line);
  }
  found.push({ heading, text: body.join("\n") });
  return found;
}

/** Every `R-0NN` the specification names, with the sections that name it. */
function requirements() {
  const byId = new Map();
  for (const section of sections()) {
    for (const match of section.text.matchAll(/\bR-\d{3}\b/g)) {
      const id = match[0];
      const entry = byId.get(id) ?? { id, sections: new Set(), code: new Set(), quoted: new Set() };
      entry.sections.add(section.heading);
      for (const title of quotedTitles(section.text)) entry.quoted.add(title);
      // The paths a section points at are the code it is describing.
      for (const path of section.text.matchAll(/`((?:zk\/)?(?:src|test)\/[^`\s]+\.ts)`/g)) {
        if (existsSync(join(root, path[1]))) entry.code.add(path[1]);
      }
      byId.set(id, entry);
    }
  }
  return [...byId.values()].sort((a, b) => a.id.localeCompare(b.id));
}

/** Every test file, with the source modules it imports. */
function testFiles() {
  const found = [];
  for (const dir of ["test", "zk/test"]) {
    const absolute = join(root, dir);
    if (!existsSync(absolute)) continue;
    for (const name of readdirSync(absolute)) {
      if (!name.endsWith(".test.ts")) continue;
      const path = join(absolute, name);
      const text = readFileSync(path, "utf8");
      const imports = new Set();
      for (const match of text.matchAll(/from\s+"([^"]+)"/g)) {
        const target = match[1];
        if (!target.startsWith(".")) continue;
        const resolved = resolve(dirname(path), target).replace(/\.js$/, ".ts");
        imports.add(relative(root, resolved).split("\\").join("/"));
      }
      found.push({ path: relative(root, path).split("\\").join("/"), text, imports });
    }
  }
  return found;
}

const TESTS = testFiles();

/**
 * The source files that name a requirement in their own comments.
 *
 * A section often describes a rule in a table and never writes the module's path, while the module says
 * `// R-006: the passport must be bound to the professional accountable for the agent` right above the check.
 * That comment is the link, and the tests that import the module are the guard.
 */
function sourcesNaming(id) {
  const found = [];
  for (const dir of ["src", "zk/src"]) {
    const absolute = join(root, dir);
    if (!existsSync(absolute)) continue;
    for (const name of readdirSync(absolute)) {
      if (!name.endsWith(".ts")) continue;
      const path = join(absolute, name);
      if (new RegExp(`\\b${id}\\b`).test(readFileSync(path, "utf8"))) found.push(relative(root, path).split("\\").join("/"));
    }
  }
  return found;
}

/** The titles a section quotes verbatim, matched against the titles the test files declare. */
function quotedTitles(text) {
  const quoted = [...text.matchAll(/"([^"\n]{20,120})"/g)].map((match) => match[1]);
  return TESTS.filter((file) => quoted.some((title) => file.text.includes(`test("${title}"`))).map((file) => file.path);
}
const ROWS = requirements().map((entry) => {
  for (const path of sourcesNaming(entry.id)) entry.code.add(path);
  // Three ways a test file can end up on a requirement's row, and they are not the same evidence:
  //
  // - it names the requirement, so a reader can open it and see the clause asserted;
  // - the section quotes its title verbatim, which is the same evidence reached from the other side;
  // - it imports the code the section points at and says nothing about the requirement. That is the weakest
  //   of the three: a file that imports `src/schema.ts` imports the checks for all seven layers, so one
  //   import puts it on the row of every requirement whose section names that module, and nothing in it has
  //   to touch the clause at all. A row held only this way reads as guarded and is not shown to be.
  const named = TESTS.filter((file) => new RegExp(`\\b${entry.id}\\b`).test(file.text)).map((file) => file.path);
  const importing = TESTS.filter((file) => [...file.imports].some((target) => entry.code.has(target))).map((file) => file.path);
  const naming = new Set([...named, ...entry.quoted]);
  const importOnly = importing.filter((path) => !naming.has(path));
  const guards = [...new Set([...named, ...importing, ...entry.quoted])].sort();
  const status =
    OUTSIDE[entry.id] !== undefined || PENDING[entry.id] !== undefined
      ? "partial"
      : guards.length > 0
        ? "guarded"
        : "unguarded";
  return { ...entry, guards, naming, importOnly, status };
});

const unguarded = ROWS.filter((row) => row.status === "unguarded");
const outside = ROWS.filter((row) => row.status === "partial" && OUTSIDE[row.id] !== undefined);
const pending = ROWS.filter((row) => row.status === "partial" && PENDING[row.id] !== undefined);
const namedOnly = ROWS.filter((row) => row.status === "guarded" && row.naming.size > 0);
const importOnlyRows = ROWS.filter((row) => row.status === "guarded" && row.naming.size === 0);

const lines = [
  "<!-- Generated by scripts/requirements-map.mjs. Do not edit by hand: run `node scripts/requirements-map.mjs`. -->",
  "",
  "# Requirements, and what holds each one",
  "",
  "Every `R-0NN` that `docs/SPEC.md` names, with the sections that name it, the code those sections point at, and",
  "the test files that name the requirement or import that code. A file marked *(import only)* imports the code and",
  "names no requirement: it is on the row because one import reaches every requirement whose section points at that",
  "module, and nothing in it is shown to exercise the clause. The file is generated, and CI fails when it does",
  "not match what the generator would write, so a test that moves or disappears takes its requirement's row with",
  "it instead of leaving a sentence that reads fine.",
  "",
  `${ROWS.length} requirements: ${namedOnly.length} guarded by a test that names the requirement, ${importOnlyRows.length} guarded only by a file that imports the code, ${outside.length} partly waiting on something outside this repository, ${pending.length} partly waiting on work in this repository that is not done, ${unguarded.length} unguarded.`,
  "",
  "| Requirement | Status | Sections | Code | Tests |",
  "| --- | --- | --- | --- | --- |",
  ...ROWS.map((row) => {
    const sectionsCell = [...row.sections].map((heading) => heading.split(" ")[0]).join(", ") || "-";
    const codeCell = [...row.code].map((path) => `\`${path}\``).join("<br>") || "-";
    const testsCell = row.guards.length > 0
      ? row.guards.map((path) => (row.importOnly.includes(path) ? `\`${path}\` *(import only)*` : `\`${path}\``)).join("<br>")
      : "-";
    return `| ${row.id} | ${row.status} | ${sectionsCell} | ${codeCell} | ${testsCell} |`;
  }),
  "",
  "## Partly waiting on something outside this repository",
  "",
  "Each of these has its mechanism here, a test that guards it, and a named missing part that this tree cannot supply.",
  "",
  ...(outside.length > 0 ? outside.map((row) => `- **${row.id}**: ${OUTSIDE[row.id]}.`) : ["- none."]),
  "",
  "## Partly waiting on work in this repository that is not done",
  "",
  "Each of these is partial for a reason this tree could close itself: the missing part is work here, not a party",
  "or an authority outside it. A reader who cannot tell the two apart reads unfinished work as someone else's.",
  "",
  ...(pending.length > 0 ? pending.map((row) => `- **${row.id}**: ${PENDING[row.id]}.`) : ["- none."]),
  "",
];

if (unguarded.length > 0) {
  lines.push("## Unguarded", "", "These are named by the specification and no test names them or imports the code they point at.", "");
  for (const row of unguarded) lines.push(`- **${row.id}**: ${[...row.sections].join(", ") || "no section"}.`);
  lines.push("");
}

lines.push(
  "## Guarded by an import, not by a test that names the requirement",
  "",
  "These are on the table as guarded, and every file on their row imports the code and names no requirement. That is",
  "not evidence that the clause is asserted: it is evidence that a module the clause lives in is imported somewhere.",
  "A row leaves this list when a test names the requirement and exercises the clause, and the test it was waiting for",
  "is the one that would fail if the behaviour were reversed.",
  "",
);
if (importOnlyRows.length > 0) {
  for (const row of importOnlyRows) lines.push(`- **${row.id}**: ${[...row.sections].join(", ") || "no section"} - ${row.importOnly.map((path) => `\`${path}\``).join(", ")}.`);
} else {
  lines.push("- none.");
}
lines.push("");

const generated = lines.join("\n");

if (process.argv.includes("--check")) {
  const committed = existsSync(outPath) ? readFileSync(outPath, "utf8") : "";
  const problems = [];
  if (committed !== generated) problems.push("docs/REQUIREMENTS.md does not match what the generator writes; run `node scripts/requirements-map.mjs`");
  if (unguarded.length > 0) problems.push(`unguarded requirements: ${unguarded.map((row) => row.id).join(", ")}`);
  if (problems.length > 0) {
    console.error(problems.join("\n"));
    process.exit(1);
  }
  console.log(`docs/REQUIREMENTS.md is current: ${ROWS.length} requirements, ${unguarded.length} unguarded, ${importOnlyRows.length} guarded only by an import.`);
} else {
  writeFileSync(outPath, generated);
  console.log(`wrote docs/REQUIREMENTS.md: ${ROWS.length} requirements, ${outside.length} outside, ${pending.length} pending work here, ${importOnlyRows.length} import-only, ${unguarded.length} unguarded`);
  if (unguarded.length > 0) console.log(`unguarded: ${unguarded.map((row) => row.id).join(", ")}`);
}
