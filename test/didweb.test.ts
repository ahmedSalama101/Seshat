// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * `did:web` resolution (SPEC §12.22, R-051).
 *
 * The method's trust model is its mapping: whatever answers at the URL the identifier names speaks for
 * that name. These tests hold the three things that keep a name from pointing somewhere else - HTTPS
 * only, the URL built from the identifier, and the document's own `id` checked - and hold the line the
 * spec draws: a `did:web` is resolvable, and it is not yet a Seshat passport.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { DID_WEB, DidWebSource, didWebToUrl, documentForDid, isDidWeb } from "../src/index.js";

test("the identifier maps to the URL the method defines", () => {
  assert.equal(didWebToUrl("did:web:example.com"), "https://example.com/.well-known/did.json");
  assert.equal(didWebToUrl("did:web:example.com:user:alice"), "https://example.com/user/alice/did.json");
  assert.equal(didWebToUrl("did:web:example.com%3A8443"), "https://example.com:8443/.well-known/did.json");
  assert.equal(DID_WEB, "did:web");
});

test("a DID that could address another host or another path is refused before any request", () => {
  for (const bad of [
    "did:web:",
    "did:web:example.com/path",
    "did:web:example.com?x=1",
    "did:web:example.com#frag",
    "did:web:example.com:..:secret",
    "did:web:https://evil.example",
    "did:seshat:abc",
  ]) {
    assert.equal(isDidWeb(bad), false, bad);
    assert.throws(() => didWebToUrl(bad), bad);
  }
});

test("a source that is not asked about a did:web is not consulted", async () => {
  const source = new DidWebSource();
  assert.equal(await source.get("did:seshat:abc"), null, "a non-did:web is not this source's business");
});

test("a document for another DID is refused, because it answers a question nobody asked", () => {
  const mine = { id: "did:web:example.com", verificationMethod: [] };
  assert.deepEqual(documentForDid(mine, "did:web:example.com"), mine);
  assert.throws(
    () => documentForDid({ id: "did:web:somebody-else.example" }, "did:web:example.com"),
    /a document for another DID answers a question nobody asked/,
  );
  assert.throws(() => documentForDid("not a document", "did:web:example.com"), /is not an object/);
  assert.throws(() => documentForDid({ verificationMethod: [] }, "did:web:example.com"), /is about undefined/);
});

test("the host must be a host name, so a did:web cannot name a scheme", () => {
  assert.throws(() => didWebToUrl("did:web:%2F%2Fevil.example"), /not a host name/);
});
