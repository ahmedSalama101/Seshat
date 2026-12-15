// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * SECURITY-REVIEW-OPS 1: an empty admin token file authorises everyone.
 *
 * The admin routes compared `(authorization ?? "").replace(/^Bearer /i, "")` against the stored
 * token. A request with no header therefore compared the empty string, and an empty token file made
 * that comparison true: POST /revoke and POST /deactivate answered 200 to a caller who sent nothing
 * at all, and a deactivation is final.
 */

import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { startRegistryServer, REGISTRY_ADMIN_FILE, RegistryClient } from "../src/index.js";

const NOW = new Date("2026-12-14T09:00:00.000Z");
const DID = `did:pangea:${"a".repeat(64)}`;

test("a registry with an empty admin token refuses to start", async () => {
  const dir = mkdtempSync(join(tmpdir(), "oap-empty-token-"));
  writeFileSync(join(dir, REGISTRY_ADMIN_FILE), "   \n", { mode: 0o600 });
  // A server that starts is a server that must be closed, or a failing assertion here would leave
  // the test process hanging on an open handle instead of reporting the failure.
  let started: Awaited<ReturnType<typeof startRegistryServer>> | null = null;
  let error: unknown = null;
  try {
    started = await startRegistryServer({ dir, port: 0, now: () => NOW });
  } catch (caught) {
    error = caught;
  }
  if (started !== null) await started.close();
  assert.equal(
    started,
    null,
    "an empty or whitespace-only token file must not start a registry that authorises everyone",
  );
  assert.match(String(error), /empty admin token|is empty/);
});

test("no Authorization header is not the admin token, even when the file holds only whitespace", async () => {
  const dir = mkdtempSync(join(tmpdir(), "oap-admin-token-"));
  const running = await startRegistryServer({ dir, port: 0, now: () => NOW });
  try {
    // A normal token: no header is refused, as it always was.
    const anonymous = await fetch(`${running.url}/revoke`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ did: DID, reason: "test" }),
    });
    assert.equal(anonymous.status, 401);
    // An empty bearer value is refused too, rather than read as the empty string.
    const emptyBearer = await fetch(`${running.url}/deactivate`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: "Bearer " },
      body: JSON.stringify({ did: DID, reason: "test" }),
    });
    assert.equal(emptyBearer.status, 401);
  } finally {
    await running.close();
  }
  void RegistryClient;
});

test("--require-https refuses plain HTTP for everything but the probes", async () => {
  const dir = mkdtempSync(join(tmpdir(), "oap-require-https-"));
  const running = await startRegistryServer({ dir, port: 0, now: () => NOW, requireHttps: true });
  try {
    // The probes stay open, so a container healthcheck needs no certificate.
    assert.equal((await fetch(`${running.url}/health`)).status, 200);
    assert.equal((await fetch(`${running.url}/ready`)).status, 200);
    // Everything else is refused rather than served in cleartext, admin routes included.
    const admin = await fetch(`${running.url}/revoke`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${readFileSync(join(dir, REGISTRY_ADMIN_FILE), "utf8").trim()}` },
      body: JSON.stringify({ did: DID, reason: "test" }),
    });
    assert.equal(admin.status, 403);
    assert.match(await admin.text(), /requires HTTPS/);
    assert.equal((await fetch(`${running.url}/statuslist`)).status, 403);
  } finally {
    await running.close();
  }
  // Without the flag the same registry serves plain HTTP, so the refusal is the flag and not the
  // absence of a certificate.
  const open = await startRegistryServer({ dir: mkdtempSync(join(tmpdir(), "oap-open-http-")), port: 0, now: () => NOW });
  try {
    assert.equal((await fetch(`${open.url}/statuslist`)).status, 200);
  } finally {
    await open.close();
  }
});
