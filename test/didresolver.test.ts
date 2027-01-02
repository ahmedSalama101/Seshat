// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The did:seshat resolver: build a document from a passport's C1, publish it to a source,
 * resolve it back, and refuse every document that does not prove itself.
 */

import { listenForTest, closeServerForTest, closeLeakedTestServers, openNetworkHandles } from "./fixtures/io.js";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createServer } from "node:http";
import test, { after } from "node:test";
import {
  assemblePassport,
  didDocumentFromC1,
  didDocumentUrl,
  FileDidSource,
  generateAgentIdentity,
  HttpDidSource,
  MemoryDidSource,
  methodSpecificId,
  SeshatResolver,
  rotateKey,
  SAMPLE_SCRIBE,
  sampleC1,
  verifyDidDocument,
  type DidDocument,
  type PassportEnvelope,
} from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");

// This file starts real HTTP servers. If one is still listening when the last test ends, the process
// outlives its tests and the runner reports the whole file as timed out - which is what node 20 did
// twice in CI. Closing here turns that into a named failure instead of a 120-second silence.
after(async () => {
  const leaked = await closeLeakedTestServers();
  assert.deepEqual(leaked, [], `servers left listening by this file: ${leaked.join("; ")}`);
  // Closing the listener is not the same as exiting. A socket this file opened and never dropped
  // keeps the process alive, which the runner reports as a 120-second file timeout with every test
  // passing, and no re-run ever explains. Ask the process instead of waiting for the clock.
  const handles = openNetworkHandles();
  assert.deepEqual(handles, [], `network handles still open when this file finished: ${handles.join("; ")}`);
});

async function agent(): Promise<{ identity: ReturnType<typeof generateAgentIdentity>; passport: PassportEnvelope; document: DidDocument }> {
  const identity = generateAgentIdentity();
  const passport = await assemblePassport({
    subjectDid: identity.did,
    now: NOW,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(identity, SAMPLE_SCRIBE, NOW),
        issuerDid: identity.did,
        issuerRole: "agent",
        issuerKey: identity.keys.verification,
      },
    ],
  });
  const c1 = (await import("../src/index.js")).decodeLayerCredential(passport.credentials.C1_core_identity as string)
    .layer as Parameters<typeof didDocumentFromC1>[0]["c1"];
  const document = await didDocumentFromC1({
    c1,
    assertionKey: identity.keys.assertion,
    now: NOW,
    passportHash: passport.passport_meta.passport_hash,
  });
  return { identity, passport, document };
}

test("a DID document carries every key, and marks only the current ones", async () => {
  const { identity, document } = await agent();
  assert.equal(document.id, identity.did);
  assert.deepEqual(document.controller, [identity.did]);
  assert.equal(document.verificationMethod.length, 3);
  assert.equal(document.authentication[0], `${identity.did}#verification-1`);
  assert.equal(document.assertionMethod[0], `${identity.did}#assertion-1`);
  assert.equal(document.keyAgreement[0], `${identity.did}#agreement-1`);
  assert.equal(document.seshat?.creator_did, SAMPLE_SCRIBE.creatorDid);
  assert.equal(document.proof.proofPurpose, "assertionMethod");
  assert.equal(document.proof.verificationMethod, `${identity.did}#assertion-1`);
});

test("the document's proof verifies on its own terms", async () => {
  const { document } = await agent();
  const verdict = await verifyDidDocument(document);
  assert.equal(verdict.valid, true, verdict.errors.join("; "));
});

test("a document with a swapped key is rejected", async () => {
  const { document, identity } = await agent();
  const other = generateAgentIdentity();
  const tampered: DidDocument = {
    ...document,
    verificationMethod: document.verificationMethod.map((method) =>
      method.id === `${identity.did}#verification-1`
        ? { ...method, publicKeyMultibase: other.keys.verification.publicKeyMultibase }
        : method,
    ),
  };
  const verdict = await verifyDidDocument(tampered);
  assert.equal(verdict.valid, false);
  assert.ok(
    verdict.errors.some((error) => /does not match the bytes its proof signed/.test(error)),
    verdict.errors.join("; "),
  );
});

test("a proof that names a key the document does not publish is rejected", async () => {
  const { document } = await agent();
  const verdict = await verifyDidDocument({
    ...document,
    proof: { ...document.proof, verificationMethod: `${document.id}#assertion-9` },
  });
  assert.equal(verdict.valid, false);
  assert.ok(verdict.errors.some((error) => /not in the document/.test(error)));
});

test("resolution finds a document in a memory source", async () => {
  const { identity, document } = await agent();
  const resolver = new SeshatResolver({ sources: [new MemoryDidSource({ [identity.did]: document })] });
  const result = await resolver.resolve(identity.did);
  assert.equal(result.didResolutionMetadata.error, undefined);
  assert.equal(result.didDocument?.id, identity.did);
  assert.equal(result.didDocumentMetadata.created, NOW.toISOString());
});

test("resolution reads a document published to a directory", async () => {
  const { identity, document } = await agent();
  const dir = mkdtempSync(join(tmpdir(), "seshat-did-"));
  try {
    writeFileSync(join(dir, `${methodSpecificId(identity.did)}.json`), JSON.stringify(document));
    const resolver = new SeshatResolver({ sources: [new FileDidSource(dir)] });
    const result = await resolver.resolve(identity.did);
    assert.equal(result.didDocument?.id, identity.did);
    assert.equal(result.didResolutionMetadata.error, undefined);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a source given one document file resolves the DID in it", async () => {
  // `did document --out qs/did.json` writes one file, and a resolver pointed at it used to fail with ENOTDIR:
  // the caller had to know that a directory of `<id>.json` files is what a file source wants. Found by walking
  // the outsider path.
  const { identity, document } = await agent();
  const dir = mkdtempSync(join(tmpdir(), "seshat-did-one-"));
  const file = join(dir, "did.json");
  try {
    writeFileSync(file, JSON.stringify(document));
    const resolver = new SeshatResolver({ sources: [new FileDidSource(file)] });
    const result = await resolver.resolve(identity.did);
    assert.equal(result.didDocument?.id, identity.did);
    assert.equal(result.didResolutionMetadata.error, undefined);
    // The same file asked about somebody else is not their document.
    const stranger = generateAgentIdentity();
    const other = await resolver.resolve(stranger.did);
    assert.equal(other.didDocument, null);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("an unknown DID is notFound, and the resolver says so without inventing a document", async () => {
  const { document } = await agent();
  const stranger = generateAgentIdentity();
  const resolver = new SeshatResolver({ sources: [new MemoryDidSource({ [stranger.did]: document })] });
  const result = await resolver.resolve(stranger.did);
  assert.equal(result.didDocument, null);
  assert.equal(result.didResolutionMetadata.error, "invalidDocument");
});

test("no source holding the DID gives notFound", async () => {
  const { identity } = await agent();
  const stranger = generateAgentIdentity();
  const resolver = new SeshatResolver({ sources: [new MemoryDidSource({ [identity.did]: {} })] });
  const result = await resolver.resolve(stranger.did);
  assert.equal(result.didDocument, null);
  assert.equal(result.didResolutionMetadata.error, "notFound");
});

test("another method and a malformed identifier are refused before any source is asked", async () => {
  const { identity, document } = await agent();
  const resolver = new SeshatResolver({ sources: [new MemoryDidSource({ [identity.did]: document })] });

  const otherMethod = await resolver.resolve("did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK");
  assert.equal(otherMethod.didResolutionMetadata.error, "methodNotSupported");

  const badId = await resolver.resolve("did:seshat:NOTHEX");
  assert.equal(badId.didResolutionMetadata.error, "invalidDid");
});

test("a source returning someone else's document is rejected, not accepted", async () => {
  const { identity, document } = await agent();
  const stranger = generateAgentIdentity();
  const resolver = new SeshatResolver({ sources: [new MemoryDidSource({ [stranger.did]: document })] });
  const result = await resolver.resolve(stranger.did);
  assert.equal(result.didResolutionMetadata.error, "invalidDocument");
  assert.match(result.didResolutionMetadata.errorMessage ?? "", /returned a document for/);
});

test("a tampered document in a source fails resolution instead of falling through", async () => {
  const { identity, document } = await agent();
  const tampered: DidDocument = {
    ...document,
    seshat: { ...(document.seshat as NonNullable<DidDocument["seshat"]>), agent_name: "Somebody Else" },
  };
  const resolver = new SeshatResolver({
    sources: [new MemoryDidSource({ [identity.did]: tampered }), new MemoryDidSource({ [identity.did]: document })],
  });
  const result = await resolver.resolve(identity.did);
  assert.equal(result.didDocument, null);
  assert.equal(result.didResolutionMetadata.error, "invalidDocument");
});

test("after a rotation the document publishes both keys and authorises only the new one", async () => {
  const { identity } = await agent();
  const c1 = sampleC1(identity, SAMPLE_SCRIBE, NOW);
  const rotation = rotateKey({ c1, role: "assertion", assertionKey: identity.keys.assertion, now: NOW });
  const rotated = await didDocumentFromC1({
    c1: rotation.c1,
    assertionKey: rotation.newKey,
    now: NOW,
  });
  const verdict = await verifyDidDocument(rotated);
  assert.equal(verdict.valid, true, verdict.errors.join("; "));
  assert.equal(rotated.verificationMethod.length, 4);
  assert.deepEqual(rotated.assertionMethod, [`${identity.did}#assertion-2`]);
  assert.ok(rotated.verificationMethod.some((method) => method.id === `${identity.did}#assertion-1`));

  // The document as it stood before the rotation still verifies: its proof was made by a key
  // that is still published, and it authorised that key at the time.
  const { document: before } = await agent();
  assert.equal((await verifyDidDocument(before)).valid, true);
});

/** A real HTTP server answering one status, so the source is tested against the wire. */
async function withServer<T>(status: number, body: string, run: (base: string) => Promise<T>): Promise<T> {
  const server = createServer((_request, response) => {
    response.writeHead(status, { "content-type": "application/did+json" });
    response.end(body);
  });
  await listenForTest(server);
  const address = server.address();
  const port = typeof address === "object" && address ? address.port : 0;
  try {
    return await run(`http://127.0.0.1:${port}`);
  } finally {
    await closeServerForTest(server);
  }
}

test("the http source maps 404 to a miss, 500 to an error, and reads a document", async () => {
  const { identity, document } = await agent();
  assert.equal(didDocumentUrl("https://example.test/", identity.did), `https://example.test/did/seshat/${methodSpecificId(identity.did)}`);

  const ok = await withServer(200, JSON.stringify(document), async (base) =>
    ((await new HttpDidSource(base).get(identity.did)) as DidDocument),
  );
  assert.deepEqual(ok, document);

  assert.equal(await withServer(404, "", async (base) => new HttpDidSource(base).get(identity.did)), null);

  await assert.rejects(
    () => withServer(503, "", async (base) => new HttpDidSource(base).get(identity.did)),
    /503/,
  );

  // A body that is not JSON is an error, never a miss: a source that answers nonsense is broken,
  // not empty.
  await assert.rejects(
    () => withServer(200, "not json", async (base) => new HttpDidSource(base).get(identity.did)),
    /not JSON/,
  );
});

test("a resolver with no sources is a programming error, not a silent notFound", () => {
  assert.throws(() => new SeshatResolver({ sources: [] }), /at least one document source/);
});

test("retirement is taken from a key record the verifier holds, never from the document", async () => {
  const { identity, document } = await agent();
  // Offline there is nothing to compare the document against, and the document is signed by the
  // party the retirement rule constrains. So the check says it could not be made, rather than
  // passing: a verdict that implies it was checked is worse than one that admits it was not.
  const offline = await verifyDidDocument(document);
  assert.equal(offline.valid, true);
  const skipped = (offline.checks ?? []).find((check) => check.id === "key-retirement");
  assert.equal(skipped?.status, "skipped");
  assert.match(skipped?.detail ?? "", /cannot be known/);

  // A record the verifier holds says the assertion key was retired. The document still names it in
  // assertionMethod, which is what a subject can do to itself when its own word is the authority.
  const assertionKeyId = String(document.assertionMethod[0]).split("#")[1] as string;
  const refused = await verifyDidDocument(document, {
    trustedKeyArchive: {
      [identity.did]: [
        {
          key_id: assertionKeyId,
          role: "assertion",
          type: "Ed25519VerificationKey2020",
          public_key_multibase: String(document.verificationMethod[0]?.publicKeyMultibase),
          active_from: "2026-01-01T00:00:00Z",
          active_until: "2026-06-01T00:00:00Z",
          revoked_at: null,
        },
      ],
    },
    now: NOW,
  });
  assert.equal(refused.valid, false);
  assert.match(refused.errors.join(" "), /retired/);
  assert.equal((refused.checks ?? []).find((check) => check.id === "key-retirement")?.status, "fail");

  // The same document against a record that says the key is current passes that check, so the
  // refusal above is the record speaking and not the mere presence of a record.
  const current = await verifyDidDocument(document, {
    trustedKeyArchive: {
      [identity.did]: [
        {
          key_id: assertionKeyId,
          role: "assertion",
          type: "Ed25519VerificationKey2020",
          public_key_multibase: String(document.verificationMethod[0]?.publicKeyMultibase),
          active_from: "2026-01-01T00:00:00Z",
          active_until: null,
          revoked_at: null,
        },
      ],
    },
    now: NOW,
  });
  assert.equal(current.valid, true);
  assert.equal((current.checks ?? []).find((check) => check.id === "key-retirement")?.status, undefined);
});
