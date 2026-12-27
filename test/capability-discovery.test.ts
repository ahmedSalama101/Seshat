// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Finding agents by what they can do.
 *
 * A declaration is not a proof and a limit is not a formality, so these tests ask the three questions
 * an answer has to keep apart: who declares this, who could actually do this request, and who I could
 * not read at all.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { discoverByCapability, type DiscoveryCandidate } from "../src/capability-discovery.js";
import type { Capability } from "../src/index.js";

const capability = "documents.write";

function candidate(did: string, entries: Capability[], options: { trust?: "self-asserted" | "peer-attested" | "role-attested"; present?: boolean; source?: string } = {}): DiscoveryCandidate {
  return {
    did,
    reading: { present: options.present ?? true, layerTrust: options.trust ?? "peer-attested", entries },
    ...(options.source !== undefined ? { source: options.source } : {}),
  };
}

test("a candidate that declares the capability is found, and the answer says what decided it", () => {
  const result = discoverByCapability([candidate("did:seshat:aaa", [{ capability }])], { capability });
  assert.equal(result.matches.length, 1);
  assert.equal(result.matches[0]?.did, "did:seshat:aaa");
  assert.equal(result.matches[0]?.reason, "allowed");
  assert.equal(result.complete, true);
  assert.equal(result.capability, capability);
});

test("matching is exact: a longer name is a capability nobody declared", () => {
  const result = discoverByCapability(
    [
      candidate("did:seshat:aaa", [{ capability: "documents.write.private" }]),
      candidate("did:seshat:bbb", [{ capability: "documents" }]),
      candidate("did:seshat:ccc", [{ capability }]),
    ],
    { capability },
  );
  assert.deepEqual(result.matches.map((match) => match.did), ["did:seshat:ccc"]);
  assert.equal(result.notDeclared, 2);
});

test("a limit below this request is a refusal with the reason, not a match", () => {
  const result = discoverByCapability(
    [candidate("did:seshat:aaa", [{ capability, limits: [{ kind: "amount", max: "10.00", currency: "USD" }] }])],
    { capability, request: { amount: { value: "50.00", currency: "USD" } } },
  );
  assert.equal(result.matches.length, 0);
  assert.equal(result.refused.length, 1);
  assert.equal(result.refused[0]?.reason, "amount-exceeds-limit");
  assert.match(result.refused[0]?.detail ?? "", /10\.00/);
});

test("a capability with no stated limit cannot allow an amount", () => {
  const result = discoverByCapability([candidate("did:seshat:aaa", [{ capability }])], {
    capability,
    request: { amount: { value: "1.00", currency: "USD" } },
  });
  assert.equal(result.matches.length, 0);
  assert.equal(result.refused[0]?.reason, "no-limit-stated");
});

test("the trust of the layer that declares it filters the answer, and the refusal says so", () => {
  const candidates = [
    candidate("did:seshat:peer", [{ capability }], { trust: "peer-attested" }),
    candidate("did:seshat:role", [{ capability }], { trust: "role-attested" }),
  ];
  const filtered = discoverByCapability(candidates, { capability, minTrust: "role-attested" });
  assert.deepEqual(filtered.matches.map((match) => match.did), ["did:seshat:role"]);
  assert.equal(filtered.refused.length, 1);
  assert.match(filtered.refused[0]?.detail ?? "", /needs role-attested/);
});

test("matches come best first: trust, then DID, so the answer is stable between runs", () => {
  const result = discoverByCapability(
    [
      candidate("did:seshat:bbb", [{ capability }], { trust: "peer-attested" }),
      candidate("did:seshat:aaa", [{ capability }], { trust: "peer-attested" }),
      candidate("did:seshat:zzz", [{ capability }], { trust: "role-attested" }),
    ],
    { capability },
  );
  assert.deepEqual(result.matches.map((match) => match.did), ["did:seshat:zzz", "did:seshat:aaa", "did:seshat:bbb"]);
});

test("a candidate whose passport could not be read is reported as an incomplete source, not as nobody", () => {
  const result = discoverByCapability(
    [candidate("did:seshat:aaa", [], { present: false, source: "registry.example" }), candidate("did:seshat:bbb", [{ capability }])],
    { capability },
  );
  assert.equal(result.matches.length, 1);
  assert.deepEqual(result.incomplete, ["registry.example"]);
  assert.equal(result.complete, false, "an unreadable source means the answer cannot be called complete");
});

test("the same unreadable source twice is reported once", () => {
  const result = discoverByCapability(
    [
      candidate("did:seshat:aaa", [], { present: false, source: "registry.example" }),
      candidate("did:seshat:bbb", [], { present: false, source: "registry.example" }),
    ],
    { capability },
  );
  assert.deepEqual(result.incomplete, ["registry.example"]);
});

test("a limit on the answer does not change what was refused or what could not be read", () => {
  const candidates = Array.from({ length: 5 }, (_, index) => candidate(`did:seshat:${String(index).padStart(3, "0")}`, [{ capability }]));
  const result = discoverByCapability(candidates, { capability, limit: 2 });
  assert.equal(result.matches.length, 2);
  assert.equal(result.notDeclared, 0);
  assert.equal(result.complete, true);
});

test("a query with no capability name is refused rather than answered", () => {
  assert.throws(() => discoverByCapability([], { capability: "  " }), /names the capability/);
});
