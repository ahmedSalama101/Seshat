// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createServer as createHttpServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { spawnForTest as spawn, spawnSyncForTest as spawnSync, waitForChildForTest } from "./fixtures/io.js";
import { attachCard, CLI, freePort, publishedList, seshat, workspace, writeDraft, type Run } from "./fixtures/cli.js";
import {
  assemblePassport,
  createWorkAgreement,
  decodeLayerCredential,
  emptyRevocationList,
  generateAgentIdentity,
  issueLayerCredential,
  issueStatusListCredential,
  keyFileFromIdentity,
  SAMPLE_SCRIBE,
  sampleC1,
  sampleC2,
  sampleC4,
  signWorkAgreement,
  statusListFileName,
  type PassportEnvelope,
} from "../src/index.js";

test("registry status-entry reports success without a line that reads as a refusal", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-status-entry-"));
  // The registry runs as a child process, not in this one: `seshat` below is spawned synchronously,
  // which would block an in-process registry from ever answering it.
  const port = await freePort();
  const registry = spawn(process.execPath, [CLI, "registry", "serve", "--dir", join(dir, "registry"), "--port", String(port)], {
    stdio: ["ignore", "pipe", "pipe"],
  });
  let registryOut = "";
  registry.stdout?.setEncoding("utf8").on("data", (chunk: string) => (registryOut += chunk));
  try {
    const url = `http://127.0.0.1:${port}`;
    const deadline = Date.now() + 15_000;
    while (!/registry listening on /.test(registryOut)) {
      if (Date.now() > deadline) assert.fail(`the registry child did not start:\n${registryOut}`);
      await new Promise((resolve) => setTimeout(resolve, 50));
    }

    assert.equal(seshat(["keygen", "--out", join(dir, "agent")]).status, 0);
    const out = join(dir, "status.json");
    const run = seshat(["registry", "status-entry", "--url", url, "--keys", join(dir, "agent", "agent.keys.json"), "--out", out]);
    assert.equal(run.status, 0, run.stdout + run.stderr);
    assert.match(run.stdout, /^wrote /m);
    // The command succeeded, so nothing it prints may read as a refusal, and it must not name the
    // file it just wrote as the problem. A reader piping this into a log has no other clue.
    assert.equal(/^issue with/m.test(run.stdout), false, run.stdout);
    assert.equal(/must declare where its status lives/.test(run.stdout + run.stderr), false, run.stdout + run.stderr);

    const written = JSON.parse(readFileSync(out, "utf8")) as { registry_did?: string | null; status_entry?: unknown };
    assert.ok(written.status_entry, "the entry is written");
    assert.match(String(written.registry_did), /^did:seshat:[0-9a-f]{64}$/);
  } finally {
    registry.kill("SIGTERM");
    await waitForChildForTest(registry, "close");
    rmSync(dir, { recursive: true, force: true });
  }
});

test("verify reaches a status list over TLS with the CA it was given", async () => {
  // A registry behind a private CA is the normal case between two parties that already know each
  // other. `--ca` reached the registry client but not the status-list fetcher, so a verification
  // against a list the passport named over https failed with "fetch failed" while every other call
  // to the same registry succeeded.
  const dir = mkdtempSync(join(tmpdir(), "seshat-verify-tls-"));
  const cert = join(process.cwd(), "test", "fixtures", "tls", "localhost-cert.pem");
  const key = join(process.cwd(), "test", "fixtures", "tls", "localhost-key.pem");
  const port = await freePort();
  const registry = spawn(
    process.execPath,
    [CLI, "registry", "serve", "--dir", join(dir, "registry"), "--port", String(port), "--tls-cert", cert, "--tls-key", key],
    { stdio: ["ignore", "pipe", "pipe"] },
  );
  let registryOut = "";
  registry.stdout?.setEncoding("utf8").on("data", (chunk: string) => (registryOut += chunk));
  try {
    const deadline = Date.now() + 15_000;
    while (!/registry listening on /.test(registryOut)) {
      if (Date.now() > deadline) assert.fail(`the registry child did not start:\n${registryOut}`);
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    const url = `https://127.0.0.1:${port}`;
    assert.equal(seshat(["keygen", "--out", join(dir, "agent")]).status, 0);
    const statusPath = join(dir, "status.json");
    const reserved = seshat([
      "registry", "status-entry", "--url", url, "--ca", cert,
      "--keys", join(dir, "agent", "agent.keys.json"), "--out", statusPath,
    ]);
    assert.equal(reserved.status, 0, reserved.stdout + reserved.stderr);

    const passportPath = join(dir, "passport.json");
    const issued = seshat([
      "issue", "--keys", join(dir, "agent", "agent.keys.json"),
      "--draft", "quickstart/passport.draft.json",
      "--status", statusPath, "--out", passportPath,
    ]);
    assert.equal(issued.status, 0, issued.stdout + issued.stderr);

    const verified = seshat(["verify", passportPath, "--status-list-url", url, "--ca", cert, "--allow-local-registries"]);
    // Exit 2: the list was reached over TLS, which is what this test is about, and the verdict is unchecked because
    // nothing bound the key to its identifier. An unchecked verdict is not a pass. (SECURITY: F1, F5)
    assert.equal(verified.status, 2, verified.stdout + verified.stderr);
    assert.match(verified.stdout, /status-lists\s+1 credential\(s\) checked against 1 status list\(s\)/);
  } finally {
    registry.kill("SIGTERM");
    await waitForChildForTest(registry, "close");
    rmSync(dir, { recursive: true, force: true });
  }
});
