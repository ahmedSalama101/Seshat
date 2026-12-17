// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

import assert from "node:assert/strict";
import test from "node:test";
import { CompactSign } from "jose";
import { signingKey } from "../src/keys.js";
import { discoveryViewProblem, verifyDiscoveryClaim } from "../src/did-discovery.js";
import { issueTrustListCredential, RegistryDirectory, registryEndpoint, type RegistryEndpoint } from "../src/federation.js";
import {
  assemblePassport, credentialsHash, didDocumentForRegistration, didDocumentHash,
  generateAgentIdentity, registrationPossession, sampleC1, SAMPLE_SCRIBE,
} from "../src/index.js";
import type { AgentIdentity } from "../src/types.js";

const NOW = new Date("2026-12-17T12:00:00Z");

async function passportFor(identity: AgentIdentity, home: string | null = null) {
  return await assemblePassport({
    subjectDid: identity.did,
    homeRegistry: home,
    now: NOW,
    layers: [{
      layer: "C1_core_identity",
      payload: sampleC1(identity, SAMPLE_SCRIBE, NOW),
      issuerDid: identity.did,
      issuerRole: "agent",
      issuerKey: identity.keys.verification,
    }],
  });
}

async function registry(name: string) {
  const identity = generateAgentIdentity();
  const endpoint = registryEndpoint(identity.did, `https://${name}.example`);
  const passport = await passportFor(identity);
  return { endpoint, identity, card: { did: identity.did, c1_credential: passport.credentials.C1_core_identity } };
}

type Fixture = Awaited<ReturnType<typeof registry>>;

async function list(fixture: Fixture, registries: RegistryEndpoint[], serial = 1) {
  return await issueTrustListCredential({
    issuerDid: fixture.identity.did,
    issuerKey: fixture.identity.keys.verification,
    id: `${fixture.endpoint.url}/trustlist`,
    registries,
    now: NOW,
    serial,
  });
}

function reader(cards: Fixture[], lists: Map<string, string>) {
  const calls: [string, string][] = [];
  return {
    calls,
    read: async (endpoint: RegistryEndpoint, path: "/card" | "/trustlist") => {
      calls.push([endpoint.url, path]);
      const fixture = cards.find((entry) => entry.endpoint.url === endpoint.url);
      const text = path === "/card" ? (fixture === undefined ? undefined : JSON.stringify(fixture.card)) : lists.get(endpoint.did);
      return typeof text === "string" ? { status: 200, text } : { status: 404, text: "" };
    },
  };
}

test("scope admits terminal registries, never reads beyond a path allowance, and keeps the path", async () => {
  const [a, b, c, d] = await Promise.all([registry("a"), registry("b"), registry("c"), registry("d")]);
  const { read, calls } = reader([a, b, c, d], new Map([
    [a.identity.did, await list(a, [{ ...b.endpoint, max_path_length: 1 }])],
    [b.identity.did, await list(b, [c.endpoint])],
    [c.identity.did, await list(c, [d.endpoint])],
  ]));
  const directory = new RegistryDirectory({ anchors: [a.endpoint], now: () => NOW });
  const result = await directory.walkScope(read, 8);
  assert.deepEqual(result.paths.map((path) => path.map((endpoint) => endpoint.did)), [
    [a.identity.did], [a.identity.did, b.identity.did], [a.identity.did, b.identity.did, c.identity.did],
  ]);
  assert.equal(result.attempted, 3);
  assert.deepEqual(result.errors, []);
  assert.ok(!calls.some(([url, path]) => url === d.endpoint.url || (url === c.endpoint.url && path === "/trustlist")));
});

test("a second signed path may grant more allowance without reading the same registry twice", async () => {
  const [a, b, c, d, e] = await Promise.all([registry("a"), registry("b"), registry("c"), registry("d"), registry("e")]);
  const { read, calls } = reader([a, b, c, d, e], new Map([
    [a.identity.did, await list(a, [b.endpoint, { ...c.endpoint, max_path_length: 2 }])],
    [c.identity.did, await list(c, [{ ...b.endpoint, max_path_length: 1 }])],
    [b.identity.did, await list(b, [d.endpoint])],
    [d.identity.did, await list(d, [e.endpoint])],
  ]));
  const result = await new RegistryDirectory({ anchors: [a.endpoint], now: () => NOW }).walkScope(read, 8);
  assert.ok(result.paths.some((path) => path.map((endpoint) => endpoint.did).join() === [a, c, b, d].map((x) => x.identity.did).join()));
  assert.equal(calls.filter(([url, path]) => url === b.endpoint.url && path === "/card").length, 1);
  assert.ok(!calls.some(([url]) => url === e.endpoint.url));
});

test("conflicting endpoints are refused, and a rolled-back list cannot extend the scope", async () => {
  const [a, b, c, d] = await Promise.all([registry("a"), registry("b"), registry("c"), registry("d")]);
  const conflicting = { ...c.endpoint, url: "https://other.example" };
  const { read, calls } = reader([a, b, c, d], new Map([
    [a.identity.did, await list(a, [c.endpoint])],
    [b.identity.did, await list(b, [conflicting])],
    [d.identity.did, await list(d, [b.endpoint])],
  ]));
  const result = await new RegistryDirectory({
    anchors: [a.endpoint, b.endpoint, d.endpoint], now: () => NOW,
    seenSerials: new Map([[d.identity.did, 2]]),
  }).walkScope(read, 8);
  assert.match(result.errors.join(" "), /conflicting/);
  assert.match(result.errors.join(" "), /rollback|rolled back|serial/);
  assert.ok(!result.paths.some((path) => path.at(-1)?.did === c.identity.did));
  assert.ok(!calls.some(([url]) => url === c.endpoint.url || url === conflicting.url));
});

for (const scenario of ["assertion role", "duplicate payload member", "duplicate protected header"] as const) {
  test(`the scope adds no edge from a trust list with ${scenario}`, async () => {
    const [anchor, peer] = await Promise.all([registry("anchor"), registry("peer")]);
    const valid = await list(anchor, [peer.endpoint]);
    const [, payload] = valid.split(".");
    const json = Buffer.from(payload!, "base64url").toString("utf8");
    const key = scenario === "assertion role" ? anchor.identity.keys.assertion : anchor.identity.keys.verification;
    // This signed in-memory conformance fixture varies only the role or JSON shape. The child
    // endpoint is a mock; adding its edge would show that an invalid list was accepted.
    const jws = new CompactSign(new TextEncoder().encode(scenario === "duplicate payload member"
      ? json.replace('"serial":1', '"serial":1,"serial":1') : json))
      .setProtectedHeader({ alg: "EdDSA", typ: "JWT", kid: `${anchor.identity.did}#${key.keyId}` });
    let credential = await jws.sign(await signingKey(key));
    if (scenario === "duplicate protected header") {
      const [header, body, signature] = credential.split(".");
      const text = Buffer.from(header!, "base64url").toString("utf8").replace('"typ":"JWT"', '"typ":"JWT","typ":"JWT"');
      credential = `${Buffer.from(text).toString("base64url")}.${body}.${signature}`;
    }
    const { read, calls } = reader([anchor, peer], new Map([[anchor.endpoint.did, credential]]));
    const result = await new RegistryDirectory({ anchors: [anchor.endpoint], now: () => NOW }).walkScope(read, 8);
    assert.deepEqual(result.paths.map((path) => path.at(-1)?.did), [anchor.endpoint.did]);
    assert.ok(!calls.some(([url]) => url === peer.endpoint.url));
    assert.match(result.errors.join(" "), scenario === "assertion role" ? /verification key/ : /duplicate JSON member/);
  });
}

test("an endpoint conflict keeps a registry reachable by an independent path", async () => {
  const [a, b, child, witness] = await Promise.all([registry("a"), registry("b"), registry("child"), registry("witness")]);
  const conflicting = { ...a.endpoint, url: "https://other.example" };
  for (const earlyConflict of [false, true]) {
    const { read, calls } = reader([a, b, child, witness], new Map([
      [a.endpoint.did, await list(a, [child.endpoint])],
      [b.endpoint.did, await list(b, [child.endpoint, { ...witness.endpoint, max_path_length: 1 }])],
      [witness.endpoint.did, await list(witness, [conflicting])],
    ]));
    const result = await new RegistryDirectory({ anchors: earlyConflict ? [a.endpoint, b.endpoint, witness.endpoint]
      : [a.endpoint, b.endpoint], now: () => NOW }).walkScope(read, 8);
    const childPath = result.paths.find((path) => path.at(-1)?.did === child.endpoint.did);
    assert.deepEqual(childPath?.map((endpoint) => endpoint.did), [b.endpoint.did, child.endpoint.did]);
    assert.match(result.errors.join(" "), /conflicting/);
    assert.ok(!result.paths.some((path) => path.some((endpoint) => endpoint.did === a.endpoint.did)));
    assert.equal(calls.filter(([url]) => url === child.endpoint.url).length, 1);
    assert.ok(!calls.some(([url]) => url === conflicting.url));
  }
});

test("a registry limit leaves an unchecked path, rather than consuming its card", async () => {
  const [a, b] = await Promise.all([registry("a"), registry("b")]);
  const { read, calls } = reader([a, b], new Map([[a.identity.did, await list(a, [b.endpoint])]]));
  const result = await new RegistryDirectory({ anchors: [a.endpoint], now: () => NOW }).walkScope(read, 1);
  assert.equal(result.attempted, 1);
  assert.match(result.errors.join(" "), /limit/);
  assert.ok(!calls.some(([url]) => url === b.endpoint.url));
});

test("a completed trust-list verification cannot lower the shared serial after its initial read", async () => {
  const [anchor, child] = await Promise.all([registry("anchor"), registry("child")]);
  const memory = new Map([[anchor.endpoint.did, 1]]);
  const { read, calls } = reader([anchor, child], new Map([[anchor.endpoint.did, await list(anchor, [child.endpoint], 2)]]));
  const directory = new RegistryDirectory({ anchors: [anchor.endpoint], seenSerials: memory, now: () => {
    // The check already read serial 1; model another lookup recording serial 3 before it commits.
    memory.set(anchor.endpoint.did, 3);
    return NOW;
  } });
  const result = await directory.walkScope(read, 8);
  assert.equal(memory.get(anchor.endpoint.did), 3);
  assert.ok(!calls.some(([url]) => url === child.endpoint.url));
  assert.match(result.errors.join(" "), /serial.*older/);
});

test("the same serial remembers its signed content across directories sharing their state", async () => {
  const [anchor, first, second] = await Promise.all([registry("anchor"), registry("first"), registry("second")]);
  const memory = new Map<string, number>();
  const walk = async (entries: RegistryEndpoint[]) => {
    const { read, calls } = reader([anchor, first, second], new Map([[anchor.endpoint.did, await list(anchor, entries, 2)]]));
    const result = await new RegistryDirectory({ anchors: [anchor.endpoint], seenSerials: memory, now: () => NOW }).walkScope(read, 8);
    return { result, calls };
  };
  for (let i = 0; i < 2; i++) {
    const { result } = await walk([first.endpoint]);
    assert.deepEqual(result.errors, []);
    assert.equal(result.paths.length, 2);
  }
  const changed = await walk([second.endpoint]);
  assert.match(changed.result.errors.join(" "), /same serial.*different signed content/);
  assert.ok(!changed.calls.some(([url]) => url === second.endpoint.url));
});

async function claim() {
  const identity = generateAgentIdentity();
  const registry = generateAgentIdentity().did;
  const did = identity.did;
  const passport = await passportFor(identity, registry);
  // RegistryClient strips the local possession member before sending the signed document.
  const { seshat_possession: _, ...didDocument } = await didDocumentForRegistration(passport, identity, NOW) as
    Awaited<ReturnType<typeof didDocumentForRegistration>> & { seshat_possession: string };
  const issue = (homeRegistry: string, document = didDocument) => registrationPossession({
    passport, identity, didDocument: document, homeRegistry, now: NOW,
  });
  return {
    did, registry, issue,
    record: {
      did, home_registry: registry, revoked: false, deactivated: false, registered_at: NOW.toISOString(),
      passport_hash: passport.passport_meta.passport_hash, credentials_hash: credentialsHash(passport),
      kind: "agent", issuer_role: null, did_document: did, did_document_hash: didDocumentHash(didDocument),
      possession: await issue(registry),
    },
    card: { did, c1_credential: passport.credentials.C1_core_identity },
    resolution: { didResolutionMetadata: {}, didDocument, didDocumentMetadata: {} },
  };
}

test("an existing home proof is checked at registration time, not expired at lookup time", async () => {
  const input = await claim();
  const verdict = await verifyDiscoveryClaim({ ...input, now: new Date("2027-01-15T12:00:00Z") });
  assert.equal(verdict.verified, true, verdict.errors.join(" "));
});

test("a missing proof, proof for another home, or mismatched document hash never confirms a claim", async () => {
  const input = await claim();
  const wrongHomeProof = await input.issue(generateAgentIdentity().did);
  for (const [record, reason] of [
    [{ ...input.record, possession: null }, /possession/],
    [{ ...input.record, possession: wrongHomeProof }, /home/],
    [{ ...input.record, did_document_hash: "0".repeat(64) }, /document hash/],
  ] as const) {
    const verdict = await verifyDiscoveryClaim({ ...input, record, now: NOW });
    assert.equal(verdict.verified, false);
    assert.match(verdict.errors.join(" "), reason);
  }
});

test("a signed but deactivated record is confirmed only as deactivated", async () => {
  const input = await claim();
  const record = { ...input.record, deactivated: true, revoked: true };
  const verdict = await verifyDiscoveryClaim({
    ...input, record, resolution: { ...input.resolution, didDocumentMetadata: { deactivated: true } }, now: NOW,
  });
  assert.equal(verdict.verified, true, verdict.errors.join(" "));
  assert.equal(verdict.status, "deactivated");
});


test("a replica 404 or candidate needs ready metadata and matching labels on every read", () => {
  const registry = generateAgentIdentity().did;
  const root = "a".repeat(64);
  const headers = {
    "x-registry-epoch": "1", "x-registry-revision": "2", "x-log-tree-size": "3",
    "x-log-root": root, "x-checkpoint-iat": "1797508800",
  };
  const input = {
    registry, readinessStatus: 200,
    readiness: { ready: true, registry_did: registry, replica_of: "https://primary.example",
      serving: { epoch: 1, revision: 2, tree_size: 3, root } },
    readinessHeaders: headers,
    reads: [headers, headers, headers],
  };
  assert.equal(discoveryViewProblem(input), null);
  assert.match(discoveryViewProblem({ ...input, readinessStatus: 503 }) ?? "", /ready/);
  assert.match(discoveryViewProblem({ ...input, reads: [{}] }) ?? "", /same ready checkpoint/);
  assert.match(discoveryViewProblem({ ...input, reads: [headers, { ...headers, "x-registry-revision": "3" }] }) ?? "", /same ready checkpoint/);
  assert.equal(discoveryViewProblem({ ...input, readiness: { ready: true, registry_did: registry }, readinessHeaders: {}, reads: [{}] }), null);
});

test("a deadline after a trust-list read leaves its child unchecked instead of scheduling a card read", async () => {
  const [anchor, child] = await Promise.all([registry("anchor"), registry("child")]);
  const fixed = reader([anchor, child], new Map([[anchor.endpoint.did, await list(anchor, [child.endpoint])]]));
  let expired = false;
  const read = async (endpoint: RegistryEndpoint, path: "/card" | "/trustlist") => {
    const result = await fixed.read(endpoint, path);
    if (path === "/trustlist") expired = true;
    return result;
  };
  const directory = new RegistryDirectory({ anchors: [anchor.endpoint], now: () => NOW });
  const result = await directory.walkScope(read, 8, () => expired);
  assert.ok(!fixed.calls.some(([url]) => url === child.endpoint.url));
  assert.match(result.errors.join(" "), /deadline/);
});
