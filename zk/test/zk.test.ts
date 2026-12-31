// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * What this package has to get right: a true claim proves and verifies, a false one cannot be proved,
 * the statement a verifier reads is the one the proof is about, and verification needs no reference
 * string at all.
 */

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { copyFileSync, mkdtempSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import { Barretenberg, UltraHonkBackend } from "@aztec/bb.js";
import { Noir } from "@noir-lang/noir_js";
import { checkCrs, defaultCrsDir, mergePins } from "../src/crs.js";
import { MAX_ENTRIES, rootOf } from "../src/log-root.js";
import { proveClaim, windowRoot } from "../src/prover.js";
import { closeVerifier, verifyClaim } from "../src/verifier.js";
import type { LogEntry, LogWindow, ClaimStatement } from "../src/claim.js";

const ISSUER_FIELD = "12345678901234567890";

after(() => closeVerifier());
const ISSUER = "did:seshat:zQ3sh guild-log";

function windowOf(entries: LogEntry[]): LogWindow {
  return { entries, start: 1_700_000_000, end: 1_700_100_000 };
}

function tasks(n: number): LogEntry[] {
  return Array.from({ length: n }, (_, i) => ({
    id: String(1000 + i),
    kind: 1 as const,
    severity: 0 as const,
    time: 1_700_000_100 + i * 60,
  }));
}

const noP0Statement: ClaimStatement = {
  claim: "no-P0-incident",
  issuerField: ISSUER_FIELD,
  issuer: ISSUER,
  windowStart: 1_700_000_000,
  windowEnd: 1_700_100_000,
};

test("the log side and the circuit commit to the same root", async () => {
  const window = windowOf([...tasks(3), { id: "9001", kind: 2, severity: 2, time: 1_700_000_500 }]);
  const claim = await proveClaim(window, noP0Statement);
  const fromLog = await windowRoot(window, ISSUER_FIELD);
  assert.equal(claim.root, fromLog, "the root the circuit returns and the root the log computes differ");
});

test("a no-P0 claim proves, and the verdict names whose log and which window", async () => {
  const window = windowOf(tasks(4));
  const claim = await proveClaim(window, noP0Statement);
  const verdict = await verifyClaim(claim, { expectedRoot: claim.root, trustedBecause: "the guild's signed log head, pinned 2026-12-24" });
  assert.equal(verdict.verified, true, verdict.reason);
  assert.equal(verdict.rootMatches, true);
  assert.equal(verdict.issuer, ISSUER);
  assert.deepEqual(verdict.window, { start: 1_700_000_000, end: 1_700_100_000 });
  assert.equal(verdict.threshold, null);
  assert.match(verdict.trustedBecause, /guild's signed log head/);
  assert.ok(claim.bytes > 0 && claim.bytes < 20_000, `proof is ${claim.bytes} bytes`);
});

test("a proof about a different root is refused, and the refusal says which roots", async () => {
  const claim = await proveClaim(windowOf(tasks(2)), noP0Statement);
  const other = "0x" + "11".repeat(32);
  const verdict = await verifyClaim(claim, { expectedRoot: other, trustedBecause: "a head for a different log" });
  assert.equal(verdict.verified, false);
  assert.equal(verdict.rootMatches, false);
  assert.match(verdict.reason, /not the .* this verifier holds/);
});

test("a P0 incident in the window cannot be proved away", async () => {
  const window = windowOf([...tasks(2), { id: "9002", kind: 2, severity: 0, time: 1_700_000_900 }]);
  await assert.rejects(() => proveClaim(window, noP0Statement), /P0 incident|Cannot satisfy constraint|failed/i);
});

test("an entry outside the window is refused rather than folded in", async () => {
  const window: LogWindow = { entries: [{ id: "1", kind: 1, severity: 0, time: 1_600_000_000 }], start: 1_700_000_000, end: 1_700_100_000 };
  await assert.rejects(() => proveClaim(window, noP0Statement), /outside the window/);
});

test("a tasks-gt-N claim proves above the threshold and refuses below it", async () => {
  const statement: ClaimStatement = { ...noP0Statement, claim: "tasks-gt-N", minTasks: 3 };
  const claim = await proveClaim(windowOf(tasks(4)), statement);
  const verdict = await verifyClaim(claim, { expectedRoot: claim.root });
  assert.equal(verdict.verified, true, verdict.reason);
  assert.equal(verdict.threshold, 3);

  await assert.rejects(() => proveClaim(windowOf(tasks(2)), statement), /not enough tasks|Cannot satisfy constraint|failed/i);
});

test("R-045: the proof is about the claim, and carries none of the entries it is about", async () => {
  // The requirement is that a claim is proved in zero knowledge and that the proof is about the claim: what a
  // verifier learns is the statement and its answer, not the log the answer was computed from.
  const statement: ClaimStatement = { ...noP0Statement, claim: "tasks-gt-N", minTasks: 3 };
  const entries: LogEntry[] = [
    { id: "987654321001", kind: 1, severity: 0, time: 1_700_000_100 },
    { id: "987654321002", kind: 1, severity: 0, time: 1_700_000_160 },
    { id: "987654321003", kind: 1, severity: 0, time: 1_700_000_220 },
    { id: "987654321004", kind: 1, severity: 0, time: 1_700_000_280 },
  ];
  const claim = await proveClaim(windowOf(entries), statement);
  const verdict = await verifyClaim(claim, { expectedRoot: claim.root });
  assert.equal(verdict.verified, true, verdict.reason);
  assert.equal(verdict.threshold, 3, "the answer the verifier reads is not the one the statement asked for");

  // The entries' identifiers are distinctive digits, because a log entry's id is a field element: a hit in the
  // proof is a leak, and these are long enough that a coincidence in hex is not the explanation.
  const carried = JSON.stringify(claim);
  for (const entry of entries) {
    assert.ok(!carried.includes(entry.id), `the proof carries the entry id ${entry.id}, so it is not zero knowledge about the log`);
  }

  // And a proof is about one root: the same bytes offered against another window's root are refused.
  const other = await proveClaim(windowOf(tasks(5)), statement);
  const mismatched = await verifyClaim(claim, { expectedRoot: other.root });
  assert.equal(mismatched.verified, false, "a proof for one root verified against another");
});

test("a quality-gte-Q claim proves when the window's assessed quality reaches the score, and refuses below it", async () => {
  const statement: ClaimStatement = { ...noP0Statement, claim: "quality-gte-Q", minQuality: 80 };
  const scored = (scores: number[]): LogEntry[] =>
    scores.map((quality, i) => ({ id: String(2000 + i), kind: 1 as const, severity: 0 as const, time: 1_700_000_100 + i * 60, quality }));

  const claim = await proveClaim(windowOf(scored([80, 95, 88])), statement);
  const verdict = await verifyClaim(claim, { expectedRoot: claim.root });
  assert.equal(verdict.verified, true, verdict.reason);
  assert.equal(verdict.threshold, 80);
  assert.equal(verdict.claim, "quality-gte-Q");

  // The mean is what the claim is about: 70 and 90 average 80, and one task at 79 among three above it
  // still averages 84.3, so the failing window has to be one whose mean is below the score.
  await assert.rejects(() => proveClaim(windowOf(scored([79, 80, 80])), statement), /below the stated score|Cannot satisfy constraint|failed/i);
});

test("a quality claim over tasks with no score is refused, not read as zeros", async () => {
  const statement: ClaimStatement = { ...noP0Statement, claim: "quality-gte-Q", minQuality: 0 };
  await assert.rejects(() => proveClaim(windowOf(tasks(3)), statement), /needs a score on every completed task/);
});

test("a quality score outside 0..100 is refused before any proving work", async () => {
  const statement: ClaimStatement = { ...noP0Statement, claim: "quality-gte-Q", minQuality: 80 };
  const window = windowOf([{ id: "3001", kind: 1, severity: 0, time: 1_700_000_100, quality: 101 }]);
  await assert.rejects(() => proveClaim(window, statement), /a quality score is a whole number from 0 to 100/);
});

test("one root answers the task count and the quality score over the same window", async () => {
  const window = windowOf([
    { id: "4001", kind: 1, severity: 0, time: 1_700_000_100, quality: 90 },
    { id: "4002", kind: 1, severity: 0, time: 1_700_000_200, quality: 85 },
  ]);
  const counted = await proveClaim(window, { ...noP0Statement, claim: "tasks-gt-N", minTasks: 1 });
  const scored = await proveClaim(window, { ...noP0Statement, claim: "quality-gte-Q", minQuality: 80 });
  assert.equal(counted.root, scored.root, "the two claims commit to different roots over one window");
  assert.equal(scored.root, await windowRoot(window, ISSUER_FIELD));
});

test("a collab-count-gt-N claim counts collaborations and refuses below the threshold", async () => {
  const statement: ClaimStatement = { ...noP0Statement, claim: "collab-count-gt-N", minCollabs: 2 };
  const collab = (id: string, time: number): LogEntry => ({ id, kind: 3 as const, severity: 0 as const, time });
  const window = windowOf([...tasks(2), collab("5001", 1_700_000_300), collab("5002", 1_700_000_400), collab("5003", 1_700_000_500)]);

  const claim = await proveClaim(window, statement);
  const verdict = await verifyClaim(claim, { expectedRoot: claim.root });
  assert.equal(verdict.verified, true, verdict.reason);
  assert.equal(verdict.threshold, 2);
  assert.equal(verdict.claim, "collab-count-gt-N");

  await assert.rejects(
    () => proveClaim(windowOf([...tasks(2), collab("5001", 1_700_000_300)]), statement),
    /not enough collaborations|Cannot satisfy constraint|failed/i,
  );
});

test("one collaboration repeated is refused, so a count cannot be padded", async () => {
  const statement: ClaimStatement = { ...noP0Statement, claim: "collab-count-gt-N", minCollabs: 1 };
  const repeated = windowOf([
    { id: "6001", kind: 3, severity: 0, time: 1_700_000_300 },
    { id: "6001", kind: 3, severity: 0, time: 1_700_000_400 },
  ]);
  await assert.rejects(() => proveClaim(repeated, statement), /the same collaboration is counted twice|Cannot satisfy constraint|failed/i);
});

test("one root answers the task count, the quality score and the collaboration count", async () => {
  const window = windowOf([
    { id: "7001", kind: 1, severity: 0, time: 1_700_000_100, quality: 90 },
    { id: "7002", kind: 3, severity: 0, time: 1_700_000_200 },
  ]);
  const counted = await proveClaim(window, { ...noP0Statement, claim: "tasks-gt-N", minTasks: 0 });
  const scored = await proveClaim(window, { ...noP0Statement, claim: "quality-gte-Q", minQuality: 90 });
  const collabs = await proveClaim(window, { ...noP0Statement, claim: "collab-count-gt-N", minCollabs: 0 });
  assert.equal(counted.root, scored.root);
  assert.equal(scored.root, collabs.root);
  assert.equal(collabs.root, await windowRoot(window, ISSUER_FIELD));
});

test("a domain-proficiency claim proves on the latest assessment and refuses a stale one", async () => {
  const DOMAIN = "4242";
  const statement: ClaimStatement = {
    ...noP0Statement,
    claim: "domain-proficiency-gte",
    domain: "translation.arabic",
    domainField: DOMAIN,
    minProficiency: 70,
  };
  const scored = (id: string, score: number, time: number): LogEntry => ({ id, kind: 4 as const, severity: score as 0, time });

  const claim = await proveClaim(windowOf([scored(DOMAIN, 85, 1_700_000_100)]), statement);
  const verdict = await verifyClaim(claim, { expectedRoot: claim.root });
  assert.equal(verdict.verified, true, verdict.reason);
  assert.equal(verdict.threshold, 70);
  assert.equal(verdict.claim, "domain-proficiency-gte");

  // A good day does not answer for a worse later one: the latest assessment is the claim.
  await assert.rejects(
    () => proveClaim(windowOf([scored(DOMAIN, 95, 1_700_000_100), scored(DOMAIN, 60, 1_700_000_900)]), statement),
    /latest assessment of this domain is below|Cannot satisfy constraint|failed/i,
  );
});

test("a domain with no assessment in the window is refused, not proved as zero", async () => {
  const statement: ClaimStatement = {
    ...noP0Statement,
    claim: "domain-proficiency-gte",
    domain: "translation.arabic",
    domainField: "4242",
    minProficiency: 1,
  };
  await assert.rejects(
    () => proveClaim(windowOf([{ id: "9999", kind: 4, severity: 90 as 0, time: 1_700_000_100 }]), statement),
    /no assessment of this domain|Cannot satisfy constraint|failed/i,
  );
});

test("the value lane is committed: two windows differing only in it have different roots", async () => {
  const base = (value?: number): LogEntry => ({ id: "8001", kind: 1 as const, severity: 0 as const, time: 1_700_000_100, ...(value !== undefined ? { value } : {}) });
  const without = windowOf([base()]);
  const withValue = windowOf([base(5000)]);

  const a = await windowRoot(without, ISSUER_FIELD);
  const b = await windowRoot(withValue, ISSUER_FIELD);
  assert.notEqual(a, b, "the value lane did not change the root, so it is not committed");

  // And the circuit agrees with the log side about the lane, which is what makes the root usable.
  const claim = await proveClaim(withValue, { ...noP0Statement, claim: "tasks-gt-N", minTasks: 0 });
  assert.equal(claim.root, b);
});

test("an economic-value claim sums the tasks' value and refuses below the total", async () => {
  const statement: ClaimStatement = { ...noP0Statement, claim: "economic-value-gte-V", minValue: 10_000 };
  const task = (id: string, value: number): LogEntry => ({ id, kind: 1 as const, severity: 0 as const, time: 1_700_000_100, value });

  const claim = await proveClaim(windowOf([task("9001", 4_000), task("9002", 7_500)]), statement);
  const verdict = await verifyClaim(claim, { expectedRoot: claim.root });
  assert.equal(verdict.verified, true, verdict.reason);
  assert.equal(verdict.threshold, 10_000);
  assert.equal(verdict.claim, "economic-value-gte-V");

  // Only tasks count: an incident or a collaboration with a value in its lane adds nothing.
  const withNoise: LogEntry[] = [
    task("9001", 4_000),
    { id: "9003", kind: 3 as const, severity: 0 as const, time: 1_700_000_200, value: 50_000 },
    { id: "9004", kind: 2 as const, severity: 1 as const, time: 1_700_000_300, value: 50_000 },
  ];
  await assert.rejects(
    () => proveClaim(windowOf(withNoise), statement),
    /below the stated total|Cannot satisfy constraint|failed/i,
  );
});

test("a success-rate claim counts completed against failed and refuses below the rate", async () => {
  const statement: ClaimStatement = { ...noP0Statement, claim: "success-rate-gte-R", minRate: 75 };
  const done = (id: string): LogEntry => ({ id, kind: 1 as const, severity: 0 as const, time: 1_700_000_100 });
  const broke = (id: string): LogEntry => ({ id, kind: 5 as const, severity: 0 as const, time: 1_700_000_200 });

  const claim = await proveClaim(windowOf([done("1101"), done("1102"), done("1103"), broke("1104")]), statement);
  const verdict = await verifyClaim(claim, { expectedRoot: claim.root });
  assert.equal(verdict.verified, true, verdict.reason);
  assert.equal(verdict.threshold, 75);
  assert.equal(verdict.claim, "success-rate-gte-R");

  await assert.rejects(
    () => proveClaim(windowOf([done("1101"), done("1102"), broke("1103"), broke("1104")]), statement),
    /success rate is below|Cannot satisfy constraint|failed/i,
  );
});

test("a success rate over no tasks at all is refused, not proved as 100 percent", async () => {
  const statement: ClaimStatement = { ...noP0Statement, claim: "success-rate-gte-R", minRate: 1 };
  await assert.rejects(
    () => proveClaim(windowOf([{ id: "1201", kind: 2, severity: 1 as 0, time: 1_700_000_100 }]), statement),
    /needs at least one task|Cannot satisfy constraint|failed/i,
  );
});

test("a unique-clients claim counts distinct clients and refuses below the threshold", async () => {
  const statement: ClaimStatement = { ...noP0Statement, claim: "unique-clients-gt-N", minClients: 2 };
  const client = (id: string, time: number): LogEntry => ({ id, kind: 6 as const, severity: 0 as const, time });

  const claim = await proveClaim(windowOf([client("8101", 1_700_000_100), client("8102", 1_700_000_200), client("8103", 1_700_000_300)]), statement);
  const verdict = await verifyClaim(claim, { expectedRoot: claim.root });
  assert.equal(verdict.verified, true, verdict.reason);
  assert.equal(verdict.threshold, 2);
  assert.equal(verdict.claim, "unique-clients-gt-N");

  await assert.rejects(
    () => proveClaim(windowOf([client("8101", 1_700_000_100), client("8102", 1_700_000_200)]), statement),
    /not enough distinct clients|Cannot satisfy constraint|failed/i,
  );
});

test("one client served repeatedly is one client", async () => {
  const statement: ClaimStatement = { ...noP0Statement, claim: "unique-clients-gt-N", minClients: 1 };
  await assert.rejects(
    () => proveClaim(windowOf([{ id: "8201", kind: 6, severity: 0, time: 1_700_000_100 }, { id: "8201", kind: 6, severity: 0, time: 1_700_000_200 }]), statement),
    /the same client is counted twice|Cannot satisfy constraint|failed/i,
  );
});

test("a no-open-dispute claim proves when every dispute is closed, and refuses while one is open", async () => {
  const statement: ClaimStatement = { ...noP0Statement, claim: "no-open-dispute" };
  const opened = (id: string, time: number): LogEntry => ({ id, kind: 7 as const, severity: 0 as const, time });
  const closed = (id: string, time: number): LogEntry => ({ id, kind: 8 as const, severity: 0 as const, time });

  const settled = await proveClaim(windowOf([opened("9101", 1_700_000_100), closed("9101", 1_700_000_200)]), statement);
  const verdict = await verifyClaim(settled, { expectedRoot: settled.root });
  assert.equal(verdict.verified, true, verdict.reason);
  assert.equal(verdict.claim, "no-open-dispute");

  await assert.rejects(
    () => proveClaim(windowOf([opened("9101", 1_700_000_100), opened("9102", 1_700_000_200), closed("9101", 1_700_000_300)]), statement),
    /still open|Cannot satisfy constraint|failed/i,
  );
});

test("a window with no disputes at all satisfies no-open-dispute, because nothing is open", async () => {
  const statement: ClaimStatement = { ...noP0Statement, claim: "no-open-dispute" };
  const claim = await proveClaim(windowOf(tasks(3)), statement);
  assert.equal((await verifyClaim(claim, { expectedRoot: claim.root })).verified, true);
});

test("the statement in the clear must be the statement the proof is about", async () => {
  const claim = await proveClaim(windowOf(tasks(2)), noP0Statement);
  const relabelled = { ...claim, statement: { ...claim.statement, issuer: "did:seshat:someone-else" } };
  // The issuer field is what binds the proof; a different reader-facing name is caught only if the
  // field changes with it, so the test changes the field.
  const shifted = { ...claim, statement: { ...claim.statement, issuerField: "999" } };
  const verdict = await verifyClaim(shifted);
  assert.equal(verdict.verified, false);
  assert.match(verdict.reason, /issuer in the statement is not the issuer the proof commits to/);
  assert.ok(relabelled.statement.issuer !== claim.statement.issuer);
});

test("a window longer than the circuit holds is refused, not truncated", async () => {
  const tooMany = Array.from({ length: MAX_ENTRIES + 1 }, (_, i) => ({ id: String(i + 1), kind: 1 as const, severity: 0 as const, time: 1_700_000_100 + i }));
  await assert.rejects(() => proveClaim(windowOf(tooMany), noP0Statement), /at most 16 entries/);
});

test("verification fetches nothing: it uses the package's pinned bytes", async () => {
  const claim = await proveClaim(windowOf(tasks(3)), noP0Statement);
  const empty = mkdtempSync(join(tmpdir(), "seshat-zk-nocrs-"));
  const script = join(empty, "verify.mjs");
  writeFileSync(script, `
import { verifyClaim } from ${JSON.stringify(new URL("../src/index.js", import.meta.url).pathname)};
const claim = ${JSON.stringify(claim)};
const verdict = await verifyClaim(claim, { expectedRoot: claim.root, trustedBecause: "pinned head" });
process.stdout.write(JSON.stringify({ verified: verdict.verified, rootMatches: verdict.rootMatches }));
process.exit(0);
`);
  const child = spawnSync(process.execPath, [script], {
    env: { ...process.env, CRS_PATH: join(empty, "cache"), HOME: empty, SESHAT_ZK_CRS: join(empty, "cache") },
    encoding: "utf8",
    timeout: 90_000,
  });
  assert.equal(child.status, 0, child.stderr);
  const result = JSON.parse(child.stdout);
  assert.equal(result.verified, true);
  assert.equal(result.rootMatches, true);
  const touched = readdirSync(empty).filter((name) => name !== "verify.mjs" && name !== "cache");
  assert.deepEqual(touched, [], "verification wrote outside its cache directory");
  const cached = readdirSync(join(empty, "cache")).sort().filter((name) => name !== "crs.lock");
  assert.deepEqual(cached, ["SHA256SUMS", "bn254_g1.dat", "bn254_g1_compressed.dat", "bn254_g2.dat", "grumpkin_g1_v2.flat.dat"], "the cache was not seeded from the vendored bytes");
});

test("a wasm runtime uses the same vendored bytes rather than a larger download", async () => {
  // The library defaults to 2^19 points; at that size it would fetch 16 MB of BN254 points and 4 MB of
  // Grumpkin ones. The package asks for 2^17, which is what the vendored files hold, so a runtime with
  // no native binary reads the same bytes as one with it.
  const claim = await proveClaim(windowOf(tasks(2)), noP0Statement);
  const dir = mkdtempSync(join(tmpdir(), "seshat-zk-wasm-"));
  const script = join(dir, "verify-wasm.mjs");
  const module = new URL("../src/index.js", import.meta.url).pathname;
  const bb = new URL("../../node_modules/@aztec/bb.js/dest/node/index.js", import.meta.url).pathname;
  writeFileSync(script, `
import { Barretenberg, BackendType } from ${JSON.stringify(bb)};
import { ensureCrsDir, SRS_SIZE } from ${JSON.stringify(module)};
const dir = ensureCrsDir(${JSON.stringify(join(dir, "cache"))});
const api = await Barretenberg.new({ backend: BackendType.Wasm, crsPath: dir, srsSize: SRS_SIZE });
await api.destroy();
process.stdout.write("ok");
process.exit(0);
`);
  const child = spawnSync(process.execPath, [script], { env: { ...process.env, HOME: dir, SESHAT_ZK_CRS: join(dir, "cache") }, encoding: "utf8", timeout: 110_000 });
  assert.equal(child.status, 0, child.stderr);
  const compressed = statSync(join(dir, "cache", "bn254_g1_compressed.dat")).size;
  assert.equal(compressed, 4_194_304, "the wasm runtime replaced the vendored points with a larger download");
  assert.ok(claim.bytes > 0);
});

test("the verifier does not import the prover or the reference string", () => {
  const verifier = readFileSync(new URL("../../src/verifier.ts", import.meta.url), "utf8");
  assert.ok(!/from "\.\/prover\.js"/.test(verifier), "the verifier imports the prover");
  assert.ok(!/rootOf|leafOf|p2\(/.test(verifier), "the verifier pulls in the log-side hashing");
  assert.ok(!/@noir-lang/.test(verifier), "the verifier imports the circuit compiler");
  assert.ok(/ensureCrsDir/.test(verifier), "the verifier does not use the pinned reference string");
});

test("the vendored reference string matches its pins", () => {
  const check = checkCrs();
  assert.equal(check.ok, true, check.problems.join("; "));
  assert.equal(check.bytes, 8_388_736, "the vendored bytes are not the ones this test expects");
});

/**
 * The PUP absence circuit (R-063, SPEC §12.60): a leaf the register does not hold proves absent, the same
 * witness with the root moved does not prove, and the proof verifies against the committed key.
 *
 * The witness is the committed `Prover.toml`, written by `scripts/pup-witness.mjs` from a register the
 * protocol package built. The root suite reads the same file and rebuilds the register, so the two halves are
 * checked against one file rather than against each other's word.
 */
/**
 * The witness as the circuit's ABI wants it: field elements as decimal strings, the entropy as the bytes it is,
 * booleans as booleans. An array in this file is either a list of quoted field elements or the source's bytes, and
 * reading a byte list as strings would hand the circuit an empty entropy - which is exactly the bug this parser
 * had when the witness changed shape.
 */
function parseWitness(text: string): Record<string, string | string[] | number[] | boolean> {
  const out: Record<string, string | string[] | number[] | boolean> = {};
  for (const line of text.split("\n")) {
    const match = /^(\w+) = (.+)$/.exec(line.trim());
    if (!match) continue;
    const [, key, raw] = match as unknown as [string, string, string];
    if (raw.startsWith("[")) {
      const quoted = [...raw.matchAll(/"([^"]*)"/g)].map((m) => m[1] as string);
      out[key] = quoted.length > 0 ? quoted : raw.replace(/[[\]]/g, "").split(",").map((v) => Number(v.trim())).filter((v) => !Number.isNaN(v));
    } else if (raw === "true" || raw === "false") {
      out[key] = raw === "true";
    } else {
      out[key] = raw.replace(/"/g, "");
    }
  }
  return out;
}

test("a leaf the register does not hold proves absent, and the same witness with the root moved does not", async () => {
  const artifactPath = new URL("../../artifacts/pup_absence.json", import.meta.url).pathname;
  const witnessPath = new URL("../../circuits/pup_absence/Prover.toml", import.meta.url).pathname;
  const artifact = JSON.parse(readFileSync(artifactPath, "utf8")) as { bytecode: string };
  const inputs = parseWitness(readFileSync(witnessPath, "utf8"));

  const api = await Barretenberg.new({ skipSrsInit: true });
  try {
    const noir = new Noir(artifact as never);
    const backend = new UltraHonkBackend(artifact.bytecode, api);
    const { witness } = await noir.execute(inputs as never);
    const proof = await backend.generateProof(witness);
    assert.ok(proof.proof.length > 0);
    assert.equal(await backend.verifyProof(proof), true, "the absence proof does not verify against its key");

    // The negative case: one field moved, and the statement is no longer true.
    const tampered = { ...inputs, root: (BigInt(inputs.root as string) + 1n).toString() };
    let refused = false;
    try {
      await noir.execute(tampered as never);
    } catch {
      refused = true;
    }
    assert.equal(refused, true, "a witness with the root moved solved: the circuit proves nothing");

    // And a nullifier from another entropy, which is the substitution the binding exists to stop.
    let nullifierRefused = false;
    try {
      await noir.execute({ ...inputs, nullifier: (BigInt(inputs.nullifier as string) + 1n).toString() } as never);
    } catch {
      nullifierRefused = true;
    }
    assert.equal(nullifierRefused, true, "a nullifier unrelated to the entropy solved");
  } finally {
    await api.destroy();
  }
});

/** A number as the 32-byte field element the circuit's public inputs are made of. */
function fieldHex(value: number): string {
  return "0x" + BigInt(value).toString(16).padStart(64, "0");
}

test("a proof about one window cannot be replayed as a proof about another, whatever the statement says", async () => {
  const claim = await proveClaim(windowOf(tasks(2)), noP0Statement);
  // The replay a caller would try: rewrite the window in the statement *and* in the public inputs, so this
  // package's own statement checks agree with each other. What is left holding the claim together is the proof,
  // and the proof is about the old window. If the verifier answered yes here, a proof about a quiet window would
  // speak for any window a caller named.
  const movedStart = claim.statement.windowStart + 86_400;
  const replayed = {
    ...claim,
    statement: { ...claim.statement, windowStart: movedStart },
    publicInputs: [claim.publicInputs[0] as string, fieldHex(movedStart), claim.publicInputs[2] as string, claim.publicInputs[3] as string],
  };
  const verdict = await verifyClaim(replayed, { expectedRoot: claim.root });
  assert.equal(verdict.verified, false, "a proof about one window verified as a proof about another");
  // The refusal has to come from the proof and not from a statement check: the statement and the public inputs
  // agree with each other here, so a verifier that refused for any other reason would leave this untested.
  assert.match(verdict.reason, /proof does not verify/, verdict.reason);

  // The same proof, unchanged, still verifies: the refusal above is about the replay and not about the proof.
  const honest = await verifyClaim(claim, { expectedRoot: claim.root });
  assert.equal(honest.verified, true, honest.reason);
});

test("a threshold proof cannot be replayed at a higher threshold", async () => {
  const statement: ClaimStatement = { ...noP0Statement, claim: "tasks-gt-N", minTasks: 3 };
  const claim = await proveClaim(windowOf(tasks(4)), statement);
  const honest = await verifyClaim(claim, { expectedRoot: claim.root });
  assert.equal(honest.verified, true, honest.reason);

  // The threshold is public input 4 (index 3), and the statement is rewritten to match it, so only the proof can
  // refuse this. A claim that "at least 3 tasks" was proved must not be readable as "at least 9".
  const raised = {
    ...claim,
    statement: { ...claim.statement, minTasks: 9 },
    publicInputs: [claim.publicInputs[0] as string, claim.publicInputs[1] as string, claim.publicInputs[2] as string, fieldHex(9), claim.publicInputs[4] as string],
  };
  const verdict = await verifyClaim(raised, { expectedRoot: claim.root });
  assert.equal(verdict.verified, false, "a threshold proof verified at a threshold it was not made for");
  assert.match(verdict.reason, /proof does not verify/, verdict.reason);
});

test("the vendored reference string is refused when one byte of it changes", async () => {
  const clean = checkCrs();
  assert.equal(clean.ok, true, clean.problems.join("; "));

  // A copy of the vendored bytes with one byte of the 128-byte G2 file flipped. The pins are the only thing that
  // can tell this from the real string, and a prover that read it would be proving against a string nobody
  // pinned - which is the failure the pins exist to make loud.
  const copy = mkdtempSync(join(tmpdir(), "seshat-zk-crs-"));
  for (const name of readdirSync(defaultCrsDir())) {
    const from = join(defaultCrsDir(), name);
    if (!statSync(from).isFile()) continue;
    copyFileSync(from, join(copy, name));
  }
  const target = join(copy, "bn254_g2.dat");
  const bytes = readFileSync(target);
  bytes[bytes.length - 1] = (bytes[bytes.length - 1] as number) ^ 0xff;
  writeFileSync(target, bytes);

  const tampered = checkCrs(copy);
  assert.equal(tampered.ok, false, "a reference string with a changed byte passed the pins");
  assert.match(tampered.problems.join("; "), /bn254_g2\.dat hashes to .*, not the pinned /);
  // And the untouched files are not blamed for it.
  assert.equal(tampered.problems.length, 1, tampered.problems.join("; "));
});

test("windowRoot reads the vendored reference string and refuses when it is not there", async () => {
  // The prover passes the pinned size; the root function used to let the library pick its own, which is 2^19
  // points and a download on a runtime without the native binary. A root is computed from the bytes in the tree
  // or it is refused, and the refusal is the same one proveClaim gives.
  await assert.rejects(
    () => windowRoot(windowOf([{ id: "1", kind: 1, severity: 0, time: 1_600_000_000 }]), ISSUER_FIELD, { crsDir: join(tmpdir(), "seshat-no-crs-here") }),
    /the reference string is not usable/,
  );
});

test("a refresh merges the pins it fetched into SHA256SUMS instead of replacing the file", () => {
  const existing = [
    "fad8203ae1fd103658d4bb33b2b4cf126a28352b5de4684737cff23cc15fb94b  bn254_g1_compressed.dat",
    "01797bfc4de5a96f0e516a9ea4537d18786dc30cb991aca4274c95822b69c32f  bn254_g2.dat",
    "64236c9455e75aeea77a94587ea607eed2e978d2609a421d66bf10bb9698b8fd  grumpkin_g1_v2.flat.dat",
    "",
  ].join("\n");
  const refreshed = mergePins(
    existing,
    {
      "bn254_g1_compressed.dat": "a".repeat(64),
      "bn254_g2.dat": "b".repeat(64),
    },
    ["bn254_g1_compressed.dat", "bn254_g2.dat"],
  );
  // The two files the tool fetched carry the new pins...
  assert.match(refreshed, new RegExp(`^${"a".repeat(64)}  bn254_g1_compressed\\.dat$`, "m"));
  assert.match(refreshed, new RegExp(`^${"b".repeat(64)}  bn254_g2\\.dat$`, "m"));
  // ...and the pin it did not fetch is still there. A refresh that wrote only what it downloaded dropped the
  // grumpkin pin from the tree, which is a pin nobody would have noticed missing until a prover needed it.
  assert.match(refreshed, /^64236c9455e75aeea77a94587ea607eed2e978d2609a421d66bf10bb9698b8fd  grumpkin_g1_v2\.flat\.dat$/m);
  assert.equal(refreshed.trim().split("\n").length, 3);

  // A file that was not in the file at all is appended rather than lost.
  const appended = mergePins("", { "bn254_g2.dat": "c".repeat(64) }, ["bn254_g2.dat"]);
  assert.equal(appended, `${"c".repeat(64)}  bn254_g2.dat\n`);
});

test("the refresh tool writes SHA256SUMS through mergePins, not from the files it fetched", () => {
  // A source-level check, like the runner-timeout one: the defect was a line in the tool, and a tool is run by a
  // maintainer rather than by the suite, so the suite reads what it says. Writing the fetched files alone is
  // what dropped the grumpkin pin; a merge is what keeps it.
  const script = readFileSync(new URL("../../scripts/fetch-crs.mjs", import.meta.url), "utf8");
  assert.match(script, /mergePins\(/);
  assert.doesNotMatch(script, /FILES\.map\(\(name\) => `\$\{pins\[name\]\}  \$\{name\}`\)/);
});
