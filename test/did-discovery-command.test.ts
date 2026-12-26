// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

import assert from "node:assert/strict";
import test from "node:test";
import { collectDiscoveryReads, parseDiscoveryCommand, type DiscoveryReader } from "../src/discovery-command.js";
import { RegistryDirectory, registryEndpoint, setAllowLocalRegistries } from "../src/federation.js";
import { assemblePassport, generateAgentIdentity, sampleC1, SAMPLE_SCRIBE } from "../src/index.js";

// The registries these tests describe listen on 127.0.0.1, and a local endpoint is refused by default (F1: a trust
// list must not aim a verifier at this machine). This is the same door `--allow-local-registries` opens, and
// `test/ssrf.test.ts` holds the refusal with the door shut.
setAllowLocalRegistries(true);

const NOW = new Date("2026-12-17T12:00:00Z");

function args(did: string, entries: [string, string | true][]) {
  return { positional: [did], flags: new Map(entries) };
}

test("discovery arguments keep exact DIDs and configured anchors, and reject an unscoped local opt-out", () => {
  const did = generateAgentIdentity().did;
  const registry = generateAgentIdentity().did;
  const https = `${registry}@https://registry.example`;
  const local = `${registry}@http://127.0.0.1:8080/prefix`;
  assert.throws(() => parseDiscoveryCommand(args(`${did}#key`, [["registry", https]])), /exact did:seshat/);
  assert.throws(() => parseDiscoveryCommand(args(did, [])), /requires --registry/);
  assert.throws(() => parseDiscoveryCommand(args(did, [["registry", local]])), /requires HTTPS/);
  assert.throws(() => parseDiscoveryCommand(args(did, [["registry", https], ["allow-local", "http://127.0.0.1:8080"]])), /already configured/);
  assert.throws(() => parseDiscoveryCommand(args(did, [["registry", `${https},${registry}@https://other.example`]])), /conflicting/);
  assert.throws(() => parseDiscoveryCommand(args(did, [["registry", `${https}?ignored=1`]])), /without.*query/);
  assert.throws(() => parseDiscoveryCommand(args(did, [["registry", https], ["max-chain-depth", "1e2"]])), /non-negative/);
  const allowed = parseDiscoveryCommand(args(did, [["registry", local], ["allow-local", "http://127.0.0.1:8080"], ["max-chain-depth", "0"], ["json", true]]));
  assert.equal(allowed.did, did);
  assert.deepEqual(allowed.anchors, [registryEndpoint(registry, "http://127.0.0.1:8080/prefix")]);
  assert.deepEqual([...allowed.localOrigins], ["http://127.0.0.1:8080"]);
  assert.equal(allowed.maxChainDepth, 0);
  assert.equal(allowed.json, true);
});

async function fixture(host: string) {
  const identity = generateAgentIdentity();
  const endpoint = registryEndpoint(identity.did, `https://${host}.example`);
  const passport = await assemblePassport({ subjectDid: identity.did, now: NOW, layers: [{
    layer: "C1_core_identity", payload: sampleC1(identity, SAMPLE_SCRIBE, NOW),
    issuerDid: identity.did, issuerRole: "agent", issuerKey: identity.keys.verification,
  }] });
  return { endpoint, card: { did: identity.did, c1_credential: passport.credentials.C1_core_identity } };
}

test("the command reader visits every known candidate, never a service URL or a collection route", async () => {
  const fixtures = await Promise.all([fixture("a"), fixture("b"), fixture("c"), fixture("d")]);
  const [a, b, c, d] = fixtures;
  const did = generateAgentIdentity().did;
  const calls: [string, string][] = [];
  const json = (status: number, value: unknown) => ({ status, body: JSON.stringify(value), headers: {} });
  const read: DiscoveryReader = async (endpoint, path) => {
    calls.push([endpoint.did, path]);
    if (path === "/card") return json(200, fixtures.find((f) => f.endpoint.did === endpoint.did)?.card);
    if (path === "/ready") return json(200, { ready: true, registry_did: endpoint.did });
    if (path === `/registry/${encodeURIComponent(did)}`) {
      if (endpoint.did === c.endpoint.did) return json(404, { error: "notFound", did });
      if (endpoint.did === d.endpoint.did) return json(404, { error: "route not found" });
      return json(200, { did, home_registry: endpoint.did, revoked: false,
        deactivated: endpoint.did === b.endpoint.did, service: "https://outside.example/anything" });
    }
    if (path === `/card/${encodeURIComponent(did)}`) return json(503, {});
    assert.fail(`unexpected route ${path}`);
  };
  const report = await collectDiscoveryReads({ did, read, maxRegistries: 8,
    directory: new RegistryDirectory({ anchors: fixtures.map((f) => f.endpoint), maxChainDepth: 0, now: () => NOW }) });
  assert.deepEqual(report.registriesWithNoRecord, [c.endpoint.did]);
  assert.deepEqual(report.candidates.map(({ registry, reportedStatus, verified }) => ({ registry, reportedStatus, verified })), [
    { registry: a.endpoint.did, reportedStatus: "active", verified: false },
    { registry: b.endpoint.did, reportedStatus: "deactivated", verified: false },
  ]);
  assert.match(report.problems.join(" "), /did not identify an exact-DID miss/);
  assert.ok(!calls.some(([, path]) => path === "/registry" || path.includes("outside")));
  assert.equal(calls.filter(([, path]) => path === `/registry/${encodeURIComponent(did)}`).length, 4);
});

test("collection preserves an observed claim but stops before resolving after the deadline", async () => {
  const anchor = await fixture("a");
  const did = generateAgentIdentity().did;
  let expired = false;
  const requests: string[] = [];
  const json = (value: unknown) => ({ status: 200, body: JSON.stringify(value), headers: {} });
  const read: DiscoveryReader = async (endpoint, path) => {
    requests.push(path);
    if (path === "/card") return json(anchor.card);
    if (path === "/ready") return json({ ready: true, registry_did: endpoint.did });
    if (path === `/registry/${encodeURIComponent(did)}`) return json({ did, home_registry: endpoint.did,
      revoked: false, deactivated: false });
    if (path === `/card/${encodeURIComponent(did)}`) expired = true;
    return json({});
  };
  const input = { did, read, maxRegistries: 8, shouldStop: () => expired,
    directory: new RegistryDirectory({ anchors: [anchor.endpoint], maxChainDepth: 0, now: () => NOW }) };
  const report = await collectDiscoveryReads(input);
  assert.equal(report.candidates.length, 1);
  assert.equal(report.candidates[0]?.verified, false);
  assert.ok(!requests.some((path) => path.startsWith("/did/")));
  assert.match(report.problems.join(" "), /deadline/);
});
