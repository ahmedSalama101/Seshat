// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * HTTP message signatures (RFC 9421).
 *
 * The first test is the RFC's own example (Appendix B.2.6) and it is the one that matters: if the signature base is
 * a byte out of place, a correct signature fails, so verifying the RFC's signature with the RFC's key proves the base
 * before any of this build's own signing is trusted. Everything after it is about the refusals, because a verifier
 * that says yes to a message it should have refused is worse than one that says no to everything.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { generateKeyPairSync } from "node:crypto";

import {
  contentDigest,
  signHttpRequest,
  signatureBase,
  verifyHttpRequest,
  type HttpMessage,
} from "../src/http-signature.js";

/** RFC 9421 Appendix B.2.6: the key, the message and the signature the RFC itself publishes. */
const RFC_KEY = { kty: "OKP", crv: "Ed25519", x: "JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs" };
const RFC_COMPONENTS = ["date", "@method", "@path", "@authority", "content-type", "content-length"];
const RFC_SIGNATURE = "wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw==";
const RFC_MESSAGE: HttpMessage = {
  method: "POST",
  url: "https://example.com/foo",
  headers: {
    date: "Tue, 20 Apr 2021 02:07:55 GMT",
    "content-type": "application/json",
    "content-length": "18",
  },
  body: null,
};

test("the signature base reproduces RFC 9421 Appendix B.2.6", async () => {
  const base = signatureBase(RFC_COMPONENTS, RFC_MESSAGE, { created: 1618884473, keyid: "test-key-ed25519" });
  assert.equal(
    base,
    [
      '"date": Tue, 20 Apr 2021 02:07:55 GMT',
      '"@method": POST',
      '"@path": /foo',
      '"@authority": example.com',
      '"content-type": application/json',
      '"content-length": 18',
      '"@signature-params": ("date" "@method" "@path" "@authority" "content-type" "content-length");created=1618884473;keyid="test-key-ed25519"',
    ].join("\n"),
  );

  // And the RFC's signature over that base verifies with the RFC's key, which is the claim that matters: a base that
  // is one byte off would fail here even though the text above looks right.
  const verdict = await verifyHttpRequest(
    {
      ...RFC_MESSAGE,
      headers: {
        ...RFC_MESSAGE.headers,
        "signature-input": `sig1=${base.slice(base.indexOf('"@signature-params": ') + '"@signature-params": '.length)}`,
        signature: `sig1=:${RFC_SIGNATURE}:`,
      },
    },
    { resolveKey: (keyid) => (keyid === "test-key-ed25519" ? RFC_KEY : null), now: 1618884473 },
  );
  assert.equal(verdict.valid, true, verdict.errors.join("; "));
});

function keypair(): { privateKeyJwk: Record<string, unknown>; publicKeyJwk: Record<string, unknown> } {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    publicKeyJwk: publicKey.export({ format: "jwk" }) as Record<string, unknown>,
    privateKeyJwk: privateKey.export({ format: "jwk" }) as Record<string, unknown>,
  };
}

test("a signed request verifies, and its body is covered by a digest", async () => {
  const keys = keypair();
  const body = new TextEncoder().encode(JSON.stringify({ hello: "world" }));
  const message: HttpMessage = { method: "POST", url: "https://registry.example.org/register", headers: {}, body };
  const headers = await signHttpRequest(message, { keyid: "agent#verification-1", privateKeyJwk: keys.privateKeyJwk });
  assert.match(headers["content-digest"] ?? "", /^sha-256=:[A-Za-z0-9+/=]+:$/);

  const verdict = await verifyHttpRequest({ ...message, headers }, {
    resolveKey: () => keys.publicKeyJwk,
    required: ["@method", "@path", "@authority", "content-digest"],
  });
  assert.equal(verdict.valid, true, verdict.errors.join("; "));
  assert.equal(verdict.keyid, "agent#verification-1");
});

test("a body that changed after signing is refused, and so is a path", async () => {
  const keys = keypair();
  const body = new TextEncoder().encode("{\"amount\":10}");
  const message: HttpMessage = { method: "POST", url: "https://registry.example.org/status/reserve", headers: {}, body };
  const headers = await signHttpRequest(message, { keyid: "k1", privateKeyJwk: keys.privateKeyJwk });
  const resolveKey = () => keys.publicKeyJwk;

  const changedBody = await verifyHttpRequest(
    { ...message, headers, body: new TextEncoder().encode("{\"amount\":1000}") },
    { resolveKey },
  );
  assert.equal(changedBody.valid, false);
  assert.match(changedBody.errors.join("; "), /content-digest header does not match the body/);

  const changedPath = await verifyHttpRequest(
    { ...message, headers, url: "https://registry.example.org/revoke" },
    { resolveKey },
  );
  assert.equal(changedPath.valid, false);
  assert.match(changedPath.errors.join("; "), /does not verify/);
});

test("a signature from outside the clock window is refused, and so is one that covers less than required", async () => {
  const keys = keypair();
  const message: HttpMessage = { method: "GET", url: "https://registry.example.org/health", headers: {} };
  const headers = await signHttpRequest(message, { keyid: "k1", privateKeyJwk: keys.privateKeyJwk }, { created: 1_600_000_000 });

  const stale = await verifyHttpRequest({ ...message, headers }, { resolveKey: () => keys.publicKeyJwk, now: 1_600_000_000 + 10_000 });
  assert.equal(stale.valid, false);
  assert.match(stale.errors.join("; "), /beyond the 120s window/);

  const narrow = await signHttpRequest(message, { keyid: "k1", privateKeyJwk: keys.privateKeyJwk }, { components: ["@method"] });
  const refused = await verifyHttpRequest({ ...message, headers: narrow }, {
    resolveKey: () => keys.publicKeyJwk,
    required: ["@method", "@authority"],
  });
  assert.equal(refused.valid, false);
  assert.match(refused.errors.join("; "), /does not cover @authority/);
});

test("a component this build does not implement is refused by name, not ignored", async () => {
  const keys = keypair();
  const message: HttpMessage = { method: "GET", url: "https://registry.example.org/card", headers: {} };
  const headers = await signHttpRequest(message, { keyid: "k1", privateKeyJwk: keys.privateKeyJwk });
  // A peer that covers a derived component this build does not implement must be told so, not quietly accepted.
  headers["signature-input"] = headers["signature-input"]?.replace('("@method"', '("@query-param";name="a" "@method"') ?? "";
  const verdict = await verifyHttpRequest({ ...message, headers }, { resolveKey: () => keys.publicKeyJwk });
  assert.equal(verdict.valid, false);
  assert.match(verdict.errors.join("; "), /which this build does not implement/);
});

test("content-digest is the RFC 9530 serialisation of the body", () => {
  const digest = contentDigest(new TextEncoder().encode("hello"));
  assert.equal(digest, "sha-256=:LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=:");
});

test("a signature this build makes with expires and tag verifies here too", async () => {
  // The review's finding: `expires` and `tag` were signed but not read, so the verifier rebuilt the base
  // without them and refused every signature that carried one - including the ones this build produced.
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const key = { keyid: `${"did:seshat:" + "a".repeat(64)}#key-1`, privateKeyJwk: privateKey.export({ format: "jwk" }) as Record<string, unknown> };
  const publicJwk = publicKey.export({ format: "jwk" }) as Record<string, unknown>;
  const created = 1_800_000_000;
  const message: HttpMessage = { method: "POST", url: "https://example.com/thing", headers: {}, body: null };
  const headers = await signHttpRequest(message, key, { created, expires: created + 300, tag: "seshat-example" });
  const signed: HttpMessage = { ...message, headers: { ...message.headers, ...headers } };
  const verdict = await verifyHttpRequest(signed, { resolveKey: () => publicJwk, now: created + 10 });
  assert.equal(verdict.valid, true, verdict.errors.join("; "));
  assert.equal(verdict.expires, created + 300);
  assert.equal(verdict.tag, "seshat-example");

  // Expired: refused, and for that reason rather than for a signature that does not verify.
  const late = await verifyHttpRequest(signed, { resolveKey: () => publicJwk, now: created + 301, maxAgeSeconds: 10_000 });
  assert.equal(late.valid, false);
  assert.match(late.errors.join("; "), /expired at/);

  // An expiry that is not after the creation is a malformed window, not a usable one.
  const backwards = await signHttpRequest(message, key, { created, expires: created });
  const backwardsVerdict = await verifyHttpRequest({ ...message, headers: { ...message.headers, ...backwards } }, { resolveKey: () => publicJwk, now: created });
  assert.equal(backwardsVerdict.valid, false);
  assert.match(backwardsVerdict.errors.join("; "), /not after the .* it was created at/);

  // A tag changed after signing is a base that changed, so the signature fails.
  const retagged = { ...signed, headers: { ...signed.headers, "signature-input": (signed.headers["signature-input"] as string).replace('tag="seshat-example"', 'tag="something-else"') } };
  const retaggedVerdict = await verifyHttpRequest(retagged, { resolveKey: () => publicJwk, now: created + 10 });
  assert.equal(retaggedVerdict.valid, false);
  assert.match(retaggedVerdict.errors.join("; "), /does not verify/);
});
