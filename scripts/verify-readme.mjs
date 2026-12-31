#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Run what the README tells a visitor to run, and fail if any of it fails.
 *
 *   node scripts/verify-readme.mjs            run every documented command
 *   node scripts/verify-readme.mjs --verbose  print each command's output as it goes
 *
 * A README is a promise about a clean clone, and a promise nobody runs is a promise that rots: the quick start had
 * five commands in a row that failed on a fresh checkout, and nothing in CI noticed because CI runs the test suite,
 * not the page. This runs the page. It is not a substitute for the tests - it is the other direction, from the
 * outside in.
 *
 * It assumes the tree is built the way the README's install section says (`npm ci && npm run build`, and the same in
 * `zk/`). The install itself is the CI job's job; this starts after it, so a failure here is a failure of a command
 * a visitor is told to type, not of a download.
 */

import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { commandsMissingFromReadme } from "../dist/src/readme-guard.js";

const repo = resolve(new URL("..", import.meta.url).pathname);
const verbose = process.argv.includes("--verbose");
const cli = join(repo, "dist", "src", "cli.js");
const failures = [];
const ran = [];
/**
 * The commands this guard typed on the page's behalf. Every one of them has to be in README.md as written: a guard
 * that runs its own argv proves nothing about the page (see `src/readme-guard.ts`).
 *
 * The registry start is the one exception, and it is one on purpose: the page says `--dir reg --port 8080`, and the
 * guard runs it on a temporary directory and a free port so it can run beside anything else on a machine. Its shape -
 * `registry serve --dir <d> --port <p>` - is the page's; only the two values differ.
 */
const documented = [];

function say(line) {
  process.stdout.write(`${line}\n`);
}

/** A port nothing is listening on, so the guard does not collide with whatever else a machine runs. */
async function freePort() {
  return await new Promise((done, fail) => {
    const server = createServer();
    server.on("error", fail);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      const port = typeof address === "object" && address !== null ? address.port : 0;
      server.close(() => done(port));
    });
  });
}

/** Run one documented command and answer what it printed. */
function run(args, options = {}) {
  const result = spawnSync(process.execPath, [cli, ...args], {
    cwd: options.cwd ?? repo,
    encoding: "utf8",
    env: { ...process.env, ...(options.env ?? {}) },
  });
  const output = `${result.stdout ?? ""}${result.stderr ?? ""}`;
  ran.push({ args, status: result.status, output });
  if (verbose) say(`\n$ seshat ${args.join(" ")}\n${output.trim()}`);
  return { status: result.status, output };
}

/** A command the README prints, with what its output has to contain. */
function expect(label, args, checks, options = {}) {
  const { status, output } = run(args, options);
  if (options.documented !== false) documented.push(args);
  const problems = [];
  for (const [what, matcher] of Object.entries(checks)) {
    if (what === "status") {
      if (status !== matcher) problems.push(`exit ${status}, expected ${matcher}`);
      continue;
    }
    if (matcher instanceof RegExp ? !matcher.test(output) : !output.includes(matcher)) {
      problems.push(`${what}: ${matcher} not in the output`);
    }
  }
  if (problems.length > 0) {
    failures.push({ label, args, problems, output });
    say(`FAIL  ${label}`);
    for (const problem of problems) say(`      ${problem}`);
  } else {
    say(`ok    ${label}`);
  }
  return output;
}

/** The README has to name the steps this script assumes; a page that drops them is a page that fails on a clone. */
function checkReadmeText() {
  const readme = readFileSync(join(repo, "README.md"), "utf8");
  const required = [
    ["the zk package's install step", /cd zk[\s\S]{0,120}npm ci/],
    ["the zk package's build step", /cd zk[\s\S]{0,200}npm run build/],
    ["a warning that a registry needs the proving system", /proving system|zk package/i],
  ];
  for (const [what, pattern] of required) {
    if (!pattern.test(readme)) {
      failures.push({ label: `README names ${what}`, args: [], problems: [`no match for ${pattern}`], output: "" });
      say(`FAIL  README names ${what}`);
    } else {
      say(`ok    README names ${what}`);
    }
  }
}

async function main() {
  if (spawnSync(process.execPath, [cli, "--help"], { encoding: "utf8" }).status !== 0) {
    say("the tree is not built: run `npm run build` first");
    process.exit(1);
  }
  checkReadmeText();

  const port = await freePort();
  const base = `http://127.0.0.1:${port}`;
  const work = mkdtempSync(join(tmpdir(), "seshat-readme-"));
  // The page's `registry serve --dir reg --port 8080`, on a temporary directory and a free port.
  const registry = spawn(process.execPath, [cli, "registry", "serve", "--dir", join(work, "reg"), "--port", String(port), "--allow-local-registries"], {
    cwd: work,
    stdio: ["ignore", "pipe", "pipe"],
  });
  let serveOut = "";
  registry.stdout.on("data", (chunk) => (serveOut += chunk));
  registry.stderr.on("data", (chunk) => (serveOut += chunk));
  const started = Date.now();
  while (!serveOut.includes("registry listening on") && Date.now() - started < 30_000) {
    await new Promise((done) => setTimeout(done, 100));
  }
  if (!serveOut.includes("registry listening on")) {
    failures.push({ label: "quick start 1: registry serve", args: ["registry", "serve"], problems: ["it never printed that it was listening"], output: serveOut });
    say("FAIL  quick start 1: registry serve");
    for (const line of serveOut.split("\n").slice(0, 6)) say(`      ${line}`);
  } else {
    say("ok    quick start 1: registry serve");
  }

  try {
    // 2. an agent, its bit, its passport
    expect("quick start 2a: keygen", ["keygen", "--out", "qs"], { "the key file": "agent.keys.json", "the did": "did:seshat:", status: 0 }, { cwd: work });
    expect(
      "quick start 2b: status-entry",
      ["registry", "status-entry", "--keys", "qs/agent.keys.json", "--out", "qs/status.json", "--url", base],
      { "the index": /index\s+0/, status: 0 },
      { cwd: work },
    );
    expect(
      "quick start 2c: issue",
      ["issue", "--keys", "qs/agent.keys.json", "--draft", join(repo, "quickstart", "passport.draft.json"), "--status", "qs/status.json", "--out", "qs/passport.json"],
      { "the layer count": "1 credential(s)", status: 0 },
      { cwd: work },
    );

    // 3. verify against the list it points at
    const verify = expect(
      "quick start 3: verify",
      ["verify", "qs/passport.json", "--status-list-url", base, "--allow-local-registries"],
      // The verdict word carries the unchecked fact: this passport names no home registry, so nothing ties its key to
      // its identifier and an unchecked verdict is not a pass. (SECURITY: F1, F5)
      { "the verdict": /VERDICT\s+VALID \(not fully checked\)/, "the usable window": /USABLE\s+until/, status: 2 },
      { cwd: work },
    );
    const checks = (verify.match(/^(PASS|SKIP|FAIL)\s/gm) ?? []).length;
    if (checks < 25) {
      failures.push({ label: "quick start 3: the check list", args: [], problems: [`${checks} checks printed, and the README's list is longer`], output: verify });
      say(`FAIL  quick start 3: the check list printed ${checks} lines`);
    } else {
      say(`ok    quick start 3: the check list (${checks} lines)`);
    }

    // 4. register it, then let the registry answer
    expect(
      "quick start 4a: registry register",
      ["registry", "register", "--keys", "qs/agent.keys.json", "--url", base, "--passport", "qs/passport.json", "--allow-local-registries"],
      { "the record": /"registered":\s*true/, status: 0 },
      { cwd: work },
    );
    expect(
      "quick start 4b: registry verify",
      ["registry", "verify", "--url", base, "--passport", "qs/passport.json", "--allow-local-registries"],
      { "the online verdict": /VERDICT\s+VALID online/, "the record": /registered=true/, status: 0 },
      { cwd: work },
    );

    // The capability section: a passport with a C2 that states a refund limit, then the answer.
    // The README stamps the agent's own DID into the draft with `jq`; the same edit is done here in Node so the
    // guard does not need jq installed to check what the page says.
    const draft = JSON.parse(readFileSync(join(repo, "quickstart", "passport-capabilities.draft.json"), "utf8"));
    const did = JSON.parse(readFileSync(join(work, "qs", "agent.keys.json"), "utf8")).did;
    draft.layers.C2_technical_qualifications.payload.credentials[0].issuer_did = did;
    writeFileSync(join(work, "qs", "capabilities.draft.json"), JSON.stringify(draft, null, 2));
    expect(
      "capabilities 1: issue with a C2 that states a limit",
      ["issue", "--keys", "qs/agent.keys.json", "--draft", "qs/capabilities.draft.json", "--no-status", "--out", "qs/passport-capabilities.json"],
      { "two layers": "2 credential(s)", status: 0 },
      { cwd: work },
    );
    expect(
      "capabilities 2: capability",
      ["capability", "--passport", "qs/passport-capabilities.json", "--capability", "payments.refund", "--amount", "5000", "--currency", "EUR", "--allow-self-issued", "C2_technical_qualifications"],
      { "the answer": /answer\s+allowed \(allowed\)/, "the trust": "self-asserted", status: 0 },
      { cwd: work },
    );
    expect(
      "capabilities 3: over the limit",
      ["capability", "--passport", "qs/passport-capabilities.json", "--capability", "payments.refund", "--amount", "9000", "--currency", "EUR", "--allow-self-issued", "C2_technical_qualifications"],
      { "the refusal": /answer\s+refused \(amount-exceeds-limit\)/, status: 1 },
      { cwd: work },
    );

    // 5. the two-party work loop, no registry
    expect("quick start 5: work demo", ["work", "demo"], { "the agreement": /agree/i, status: 0 }, { cwd: work });

    // The library demo the README names as `seshat demo`.
    expect("the seven-layer demo", ["demo"], { "its own result line": /all \d+ expectations held/, status: 0 }, { cwd: work });

    // 6. two owners, two agents, one agreement, a stranger who checks it
    const twoOwners = spawnSync("npm", ["run", "--silent", "demo:two-owners"], {
      cwd: repo,
      encoding: "utf8",
      env: { ...process.env },
      timeout: 180_000,
    });
    const twoOut = `${twoOwners.stdout ?? ""}${twoOwners.stderr ?? ""}`;
    if (twoOwners.status !== 0 || /demo failed/i.test(twoOut)) {
      failures.push({ label: "quick start 6: demo:two-owners", args: ["npm", "run", "demo:two-owners"], problems: [`exit ${twoOwners.status}`], output: twoOut });
      say(`FAIL  quick start 6: demo:two-owners`);
      for (const line of twoOut.split("\n").slice(-8)) say(`      ${line}`);
    } else {
      say("ok    quick start 6: demo:two-owners");
      // The receipt the work-loop section verifies is the one that demo just wrote.
      expect(
        "work loop: work payment on the receipt the demo wrote",
        ["work", "payment", "--receipt", "demo-out/payment.receipt.json", "--client", "demo-out/client.passport.json", "--worker", "demo-out/worker.passport.json"],
        { "the verdict": /VERDICT\s+VALID payment receipt/, "who signed": "signed by client", status: 0 },
        { cwd: repo },
      );
    }
  } finally {
    registry.kill("SIGTERM");
    await new Promise((done) => setTimeout(done, 300));
    registry.kill("SIGKILL");
    rmSync(work, { recursive: true, force: true });
  }

  // The page has to be the page these commands came from.
  const readme = readFileSync(join(repo, "README.md"), "utf8");
  const missing = commandsMissingFromReadme(readme, documented, repo, { [base]: "http://127.0.0.1:8080" });
  if (missing.length > 0) {
    failures.push({
      label: "the README prints every command this guard ran",
      args: [],
      problems: missing.map((argv) => `README.md does not contain: ${argv.join(" ")}`),
      output: "",
    });
    say("FAIL  the README prints every command this guard ran");
    for (const argv of missing) say(`      not in README.md: ${argv.join(" ")}`);
  } else {
    say(`ok    the README prints all ${documented.length} commands this guard ran`);
  }

  say("");
  if (failures.length > 0) {
    say(`${failures.length} documented command(s) failed:`);
    for (const failure of failures) say(`  - ${failure.label}: ${failure.problems.join("; ")}`);
    process.exitCode = 1;
  } else {
    say(`the README's commands all ran (${ran.length} of them)`);
  }
}

await main();
