// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A load test that reports numbers, not impressions.
 *
 * It builds a registry in this process, registers `--agents` passports, then runs a closed-loop
 * load for `--seconds` at `--concurrency` against the routes a deployment actually serves:
 * `/health` (what a probe asks), `/statuslist` (what every verifier fetches), `/did/seshat/<id>`
 * (resolution) and `/verify` (the expensive one: signature checks, a status list, the log).
 *
 *   node scripts/loadtest.mjs --seconds 20 --concurrency 16 --agents 50
 *
 * Numbers from one machine, one process, no TLS. They bound what a single registry process does
 * on that machine; they are not a capacity plan.
 */

import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { performance } from "node:perf_hooks";
import {
  assemblePassport,
  cardsFromPassports,
  generateAgentIdentity,
  sampleC1,
  SAMPLE_SCRIBE,
  startRegistryServer,
  statusEntry,
  RegistryClient,
  didDocumentForRegistration,
} from "../dist/src/index.js";

const args = new Map();
for (let index = 2; index < process.argv.length; index += 2) {
  args.set(process.argv[index]?.replace(/^--/, ""), process.argv[index + 1]);
}
const seconds = Number(args.get("seconds") ?? 10);
const concurrency = Number(args.get("concurrency") ?? 8);
const agentCount = Number(args.get("agents") ?? 20);
// The real clock, not a fixed instant: a reservation is signed by the client at its own clock, and a
// registry pinned to a date the client's signature is not yet at refuses it as dated in the future.
const NOW = new Date();

const dir = mkdtempSync(join(tmpdir(), "seshat-load-"));
const registry = await startRegistryServer({ dir, port: 0, now: () => NOW, rateLimit: false });
const client = new RegistryClient(registry.url);

// Register the passports the /verify leg will present.
const passports = [];
for (let index = 0; index < agentCount; index += 1) {
  const identity = generateAgentIdentity();
  // A reservation is signed by the key its C1 names; without the identity the registry answers an
  // error body and every passport below is built from an undefined index.
  const reserved = await client.reserve(identity.did, { identity });
  if (reserved.status !== 200) throw new Error(`reservation failed: ${JSON.stringify(reserved.body)}`);
  const statusIndex = reserved.body.status_list_index;
  const passport = await assemblePassport({
    subjectDid: identity.did,
    now: NOW,
    homeRegistry: registry.registryDid,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(identity, SAMPLE_SCRIBE, NOW),
        issuerDid: identity.did,
        issuerRole: "agent",
        issuerKey: identity.keys.verification,
        credentialStatus: statusEntry(registry.listId, statusIndex),
      },
    ],
  });
  const document = await didDocumentForRegistration(passport, identity, NOW);
  const registered = await client.register({ passport, didDocument: document, identity });
  if (registered.status !== 201) throw new Error(`registration failed: ${JSON.stringify(registered.body)}`);
  passports.push({ did: identity.did, passport });
}
void cardsFromPassports;

const legs = [
  { name: "GET /health", run: async () => await fetch(`${registry.url}/health`) },
  { name: "GET /statuslist", run: async () => await fetch(`${registry.url}/statuslist`) },
  {
    name: "GET /did/seshat/<id>",
    // The route takes the method-specific id, not the whole DID.
    run: async (index) =>
      await fetch(`${registry.url}/did/seshat/${passports[index % passports.length].did.slice("did:seshat:".length)}`),
  },
  {
    name: "POST /verify",
    run: async (index) =>
      await fetch(`${registry.url}/verify`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ passport: passports[index % passports.length].passport }),
      }),
  },
];

console.log(`registry ${registry.registryDid}`);
console.log(`${agentCount} registered passports, ${seconds}s per leg, concurrency ${concurrency}, rate limit off\n`);
console.log("route                     requests   req/s    p50ms   p95ms   p99ms   max ms   errors");

for (const leg of legs) {
  const latencies = [];
  let errors = 0;
  let issued = 0;
  const deadline = performance.now() + seconds * 1000;
  const workers = Array.from({ length: concurrency }, async (_, worker) => {
    let index = worker;
    while (performance.now() < deadline) {
      const started = performance.now();
      try {
        const response = await leg.run(index);
        await response.arrayBuffer();
        if (!response.ok) errors += 1;
      } catch {
        errors += 1;
      }
      latencies.push(performance.now() - started);
      issued += 1;
      index += concurrency;
    }
  });
  const wallStart = performance.now();
  await Promise.all(workers);
  const wall = (performance.now() - wallStart) / 1000;
  latencies.sort((a, b) => a - b);
  const at = (fraction) => latencies[Math.min(latencies.length - 1, Math.floor(latencies.length * fraction))] ?? 0;
  console.log(
    `${leg.name.padEnd(24)}${String(issued).padStart(9)}${(issued / wall).toFixed(0).padStart(8)}` +
      `${at(0.5).toFixed(1).padStart(8)}${at(0.95).toFixed(1).padStart(8)}${at(0.99).toFixed(1).padStart(8)}` +
      `${(latencies[latencies.length - 1] ?? 0).toFixed(1).padStart(9)}${String(errors).padStart(9)}`,
  );
}

const metrics = await (await fetch(`${registry.url}/metrics`)).json();
console.log(`\ncounters: ${metrics.requests} requests, in-flight ${metrics.in_flight}, by status ${JSON.stringify(metrics.by_status)}`);
console.log(`store: ${JSON.stringify(metrics.store)}`);
await registry.close();
rmSync(dir, { recursive: true, force: true });
