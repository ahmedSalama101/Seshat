// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test, { type TestContext } from "node:test";
import {
  closeServerForTest, listenForTest, spawnForTest, startRegistryForTest, waitForChildForTest,
} from "./fixtures/io.js";
import { discoveryHttpReader, isPublicDiscoveryAddress } from "../src/discovery-transport.js";
import { summarizeDiscovery } from "../src/discover.js";
import { assemblePassport, didDocumentForRegistration, discoverDid, generateAgentIdentity, RegistryClient,
  registryEndpoint, sampleC1, SAMPLE_SCRIBE, statusEntry, type RunningRegistry } from "../src/index.js";

async function registry(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), "seshat-discovery-"));
  let started: RunningRegistry | undefined;
  t.after(async () => {
    try { await started?.close(); } finally { rmSync(dir, { recursive: true, force: true }); }
  });
  started = await startRegistryForTest({ dir, port: 0 });
  return started;
}

async function registered(home: RunningRegistry): Promise<string> {
  const identity = generateAgentIdentity();
  const now = new Date();
  const client = new RegistryClient(home.url);
  const reserve = await client.reserve(identity.did, { identity, now });
  assert.equal(reserve.status, 200, JSON.stringify(reserve.body));
  const passport = await assemblePassport({ subjectDid: identity.did, homeRegistry: home.registryDid, now,
    layers: [{ layer: "C1_core_identity", payload: sampleC1(identity, SAMPLE_SCRIBE, now),
      issuerDid: identity.did, issuerRole: "agent", issuerKey: identity.keys.verification,
      credentialStatus: statusEntry(home.listId, Number(reserve.body.status_list_index)) }] });
  const didDocument = await didDocumentForRegistration(passport, identity, now);
  const registration = await client.register({ passport, didDocument, identity });
  assert.equal(registration.status, 201, JSON.stringify(registration.body));
  return identity.did;
}

test("explicit live discovery separates a scoped hit, a completed miss, and an unchecked scope", async (t) => {
  const home = await registry(t);
  const empty = await registry(t);
  const did = await registered(home);
  const anchors = [home, empty].map((item) => registryEndpoint(item.registryDid, item.url));
  const config = { anchors, localOrigins: [home.url, empty.url], maxChainDepth: 0 };
  const result = await discoverDid({ did, ...config });
  assert.equal(result.outcome, "foundWithinScope", JSON.stringify(result));
  assert.equal(result.candidates[0]?.verified, true);
  assert.deepEqual(result.candidates[0]?.path, [home.registryDid]);
  assert.deepEqual(result.registriesWithNoRecord, [empty.registryDid]);
  const missing = await discoverDid({ did: generateAgentIdentity().did, ...config });
  assert.equal(missing.outcome, "notFoundWithinScope");
  assert.equal(missing.registriesWithNoRecord.length, 2);
  const capped = await discoverDid({ did, ...config, budget: { requests: 6 } });
  assert.equal(capped.requestsAttempted, 6);
  assert.equal(capped.outcome, "incomplete");
  assert.equal(capped.candidates[0]?.verified, true);
  assert.match(capped.problems.join(" "), /request budget/);
  assert.equal((await discoverDid({ did, ...config, budget: { registries: 1 } })).outcome, "incomplete");

  const cli = join(process.cwd(), "dist", "src", "cli.js");
  const child = spawnForTest(process.execPath, [cli, "did", "discover", did, "--registry", `${home.registryDid}@${home.url}`,
    "--allow-local", home.url, "--allow-local-registries", "--max-chain-depth", "0", "--json"], { stdio: ["ignore", "pipe", "pipe"] });
  let stdout = "";
  let stderr = "";
  child.stdout.setEncoding("utf8").on("data", (text: string) => { stdout += text; });
  child.stderr.setEncoding("utf8").on("data", (text: string) => { stderr += text; });
  assert.equal(await waitForChildForTest(child, "close"), 0, stderr);
  assert.equal(JSON.parse(stdout).outcome, "foundWithinScope");
});

test("competing in-scope claims remain ambiguous even if only one verifies or is active", () => {
  const registries = [generateAgentIdentity().did, generateAgentIdentity().did];
  const candidates = registries.map((registry, i) => ({ registry, endpoint: `https://registry${i}.example`, path: [registry],
    verified: i === 0, problems: [], reportedStatus: i === 0 ? "active" as const : "deactivated" as const, replicaView: null }));
  const result = summarizeDiscovery({ did: generateAgentIdentity().did, candidates, problems: [],
    registriesAttempted: 2, registriesWithNoRecord: [] }, 6, ["another registry was not checked"]);
  assert.equal(result.outcome, "ambiguous");
  assert.equal(result.candidates.length, 2);
  assert.match(result.problems.join(" "), /not checked/);
});

test("discovery requires a public socket destination and does not follow redirects", async (t) => {
  for (const address of ["127.0.0.1", "169.254.1.1", "10.0.0.1", "100.64.0.1", "198.51.100.2", "::", "::1",
    "::ffff:7f00:1", "fc00::1", "fe80::1", "2001:db8::1", "2002::1", "3fff::1"]) assert.equal(isPublicDiscoveryAddress(address), false, address);
  for (const address of ["8.8.8.8", "2606:4700:4700::1111"]) assert.equal(isPublicDiscoveryAddress(address), true, address);
  let connected = 0;
  const server = createServer((_request, response) => {
    response.writeHead(302, { location: "/not-followed" });
    response.end();
  });
  server.on("connection", () => { connected++; });
  await listenForTest(server);
  t.after(() => closeServerForTest(server));
  const address = server.address();
  assert.ok(address && typeof address === "object");
  const registry = generateAgentIdentity().did;
  const local = `http://127.0.0.1:${address.port}`;
  const guarded = discoveryHttpReader({ allowLocal: new Set([local]), signal: AbortSignal.timeout(3000), onRequest: () => undefined });
  await assert.rejects(guarded(registryEndpoint(registry, `https://127.0.0.1:${address.port}`), "/card", "application/json"), /non-public/);
  await assert.rejects(guarded(registryEndpoint(registry, `https://localhost:${address.port}`), "/card", "application/json"), /public addresses/);
  assert.equal(connected, 0);
  await assert.rejects(guarded(registryEndpoint(registry, local), "/card", "application/json"), /redirected more than 0/);
  assert.equal(connected, 1);
});

test("a connection that stalls cannot outlive the discovery operation budget", async (t) => {
  const server = createServer(() => undefined);
  await listenForTest(server);
  t.after(() => closeServerForTest(server));
  const address = server.address();
  assert.ok(address && typeof address === "object");
  const origin = `http://127.0.0.1:${address.port}`;
  const result = await discoverDid({ did: generateAgentIdentity().did,
    anchors: [registryEndpoint(generateAgentIdentity().did, origin)], localOrigins: [origin], budget: { timeoutMs: 200 } });
  assert.equal(result.outcome, "incomplete");
  assert.equal(result.requestsAttempted, 1);
  assert.match(result.problems.join(" "), /deadline/);
});

test("the deadline includes normalization and does not inspect later anchors after expiry", async () => {
  const did = generateAgentIdentity().did;
  let laterAnchorRead = false;
  const budget = { timeoutMs: 5 };
  const first = { did: generateAgentIdentity().did, get url() {
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 25);
    return "https://127.0.0.1";
  } };
  const second = { did: generateAgentIdentity().did, get url() {
    laterAnchorRead = true;
    return "https://127.0.0.2";
  } };
  const result = await discoverDid({ did, anchors: [first, second], budget });
  assert.equal(laterAnchorRead, false);
  assert.equal(result.outcome, "incomplete");
  assert.equal(result.requestsAttempted, 0);
  assert.match(result.problems.join(" "), /deadline/);
});
