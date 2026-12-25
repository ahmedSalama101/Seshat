// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * `did:ion` resolution (SPEC §12.55, R-051).
 *
 * The same three rules `did:web` gets - HTTPS only, the URL built from the identifier, the document's own
 * `id` checked - plus the one that is this method's: the node is the caller's, because ION is a network of
 * nodes and which one a verifier trusts is its decision.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { DID_ION, DidIonSource, didIonToUrl, ionResolutionFor, isDidIon, MemoryDidSource, SeshatResolver } from "../src/index.js";

const LONG_FORM =
  "did:ion:EiDahaOGH-liLLdDtTxEAdc8i-cfCz-WUcQdRJheMVNn3A:eyJkZWx0YSI6eyJwYXRjaGVzIjpbXX0sInN1ZmZpeERhdGEiOnsiZGVsdGFIYXNoIjoiRWlEM2";

test("the identifier maps to the node's resolution endpoint, and nothing else can be addressed", () => {
  assert.equal(didIonToUrl("https://ion.example", "did:ion:EiABC"), "https://ion.example/identifiers/EiABC");
  assert.equal(
    didIonToUrl("https://ion.example/", LONG_FORM),
    `https://ion.example/identifiers/${encodeURIComponent(LONG_FORM.slice(DID_ION.length + 1))}`,
    "a long-form suffix is one path segment, so it cannot add a path of its own",
  );
  assert.equal(DID_ION, "did:ion");

  for (const bad of [
    "did:ion:",
    "did:ion:a/b",
    "did:ion:a?x=1",
    "did:ion:a#frag",
    "did:ion:a:..:secret",
    "did:ion:a\\b",
    "did:seshat:abc",
  ]) {
    assert.equal(isDidIon(bad), false, bad);
    assert.throws(() => didIonToUrl("https://ion.example", bad), bad);
  }
  // A node that is not HTTPS is refused: the answer has to be checkable against something.
  assert.throws(() => didIonToUrl("http://ion.example", "did:ion:EiABC"), /must be an https URL/);
});

test("a source with no node, or with one that is not HTTPS, is refused at construction", () => {
  assert.throws(() => new DidIonSource({ resolverUrl: "http://ion.example" }), /needs the https URL of an ION node/);
  const source = new DidIonSource({ resolverUrl: "https://ion.example" });
  assert.equal(source.name, "did:ion");
});

test("the node's resolution result is read, and a document about another DID is refused", () => {
  const did = "did:ion:EiABC";
  const document = { id: did, verificationMethod: [{ id: `${did}#key-1` }] };
  const wrapped = ionResolutionFor({ didDocument: document, didDocumentMetadata: { created: "2026-01-01T00:00:00Z" } }, did);
  assert.deepEqual(wrapped.document, document);
  assert.equal(wrapped.metadata.created, "2026-01-01T00:00:00Z");

  // A gateway that strips the wrapper answers with the document itself, and that is the answer.
  assert.deepEqual(ionResolutionFor(document, did).document, document);

  // A document about somebody else is refused, whatever the node says.
  assert.throws(() => ionResolutionFor({ didDocument: { id: "did:ion:SomebodyElse" } }, did), /answers a question nobody asked/);
  assert.throws(() => ionResolutionFor({ didDocument: { id: "did:web:example.com" } }, did), /answers a question nobody asked/);
  assert.throws(() => ionResolutionFor("not a result", did), /is not an object/);
  assert.throws(() => ionResolutionFor({ didDocument: null }, did), /is not an object/);
});

test("a source is not consulted about something that is not a did:ion", async () => {
  const source = new DidIonSource({ resolverUrl: "https://ion.example" });
  assert.equal(await source.get("did:seshat:abc"), null);
  assert.equal(await source.getResolution("did:web:example.com"), null);
});

test("the resolver answers a did:ion when it was given an ION source, and says which methods it speaks", async () => {
  const did = "did:ion:EiABC";
  const document = { id: did, verificationMethod: [] };
  const source = {
    name: "did:ion",
    get: async () => document,
    getResolution: async () => ({ document, metadata: { created: "2026-01-01T00:00:00Z" } }),
  };
  const withIon = new SeshatResolver({ sources: [new MemoryDidSource({})], otherMethods: { ion: source } });
  const resolved = await withIon.resolve(did);
  assert.equal(resolved.didResolutionMetadata.error, undefined);
  assert.equal(resolved.didDocument?.id, did);
  assert.equal(resolved.didDocumentMetadata.created, "2026-01-01T00:00:00Z");

  // A method with no source is refused by name, and the message says what it does answer.
  const withoutIon = new SeshatResolver({ sources: [new MemoryDidSource({})] });
  const refused = await withoutIon.resolve(did);
  assert.equal(refused.didResolutionMetadata.error, "methodNotSupported");

  // A source that answers with another DID's document is refused as an invalid document, not trusted.
  const wrong = new SeshatResolver({
    sources: [new MemoryDidSource({})],
    otherMethods: { ion: { name: "did:ion", get: async () => ({ id: "did:ion:SomebodyElse" }) } },
  });
  const invalid = await wrong.resolve(did);
  assert.equal(invalid.didResolutionMetadata.error, "invalidDocument");

  // A source that throws is a source problem, not a missing DID.
  const broken = new SeshatResolver({
    sources: [new MemoryDidSource({})],
    otherMethods: {
      ion: {
        name: "did:ion",
        get: async () => {
          throw new Error("the node is unreachable");
        },
      },
    },
  });
  const unavailable = await broken.resolve(did);
  assert.equal(unavailable.didResolutionMetadata.error, "sourceUnavailable");
  assert.match(String(unavailable.didResolutionMetadata.errorMessage), /unreachable/);

  // And a miss is a miss.
  const empty = new SeshatResolver({
    sources: [new MemoryDidSource({})],
    otherMethods: { ion: { name: "did:ion", get: async () => null } },
  });
  assert.equal((await empty.resolve(did)).didResolutionMetadata.error, "notFound");
});
