// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The suite a DID method has to pass, run against this one (SPEC §12.63, R-067).
 *
 * R-067's remaining half is registration, which belongs to a standards body. This is the half that does not:
 * the suite, ready, and this build's method held to it. A suite written after a registration is a suite written
 * to fit whatever the implementation did.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  didDocumentFromC1,
  generateAgentIdentity,
  MemoryDidSource,
  runDidMethodConformance,
  sampleC1,
  SAMPLE_SCRIBE,
  SeshatResolver,
  seshatMethodUnderTest,
  SESHAT_MALFORMED_DID,
  SESHAT_UNKNOWN_DID,
  type DidMethodUnderTest,
} from "../src/index.js";

const NOW = new Date("2026-12-25T03:00:00.000Z");

async function adapter(): Promise<DidMethodUnderTest> {
  const identity = generateAgentIdentity();
  const document = await didDocumentFromC1({
    c1: sampleC1(identity, SAMPLE_SCRIBE, NOW),
    assertionKey: identity.keys.assertion,
    now: NOW,
  });
  // A source that publishes metadata beside the document, because that is how a registry-side deactivation
  // reaches a resolver: only the subject can sign a document that says it is deactivated, so the registry says
  // it in the metadata it publishes beside the document instead.
  let deactivated = false;
  const source = {
    name: "memory",
    async get(did: string): Promise<unknown | null> {
      return did === identity.did ? document : null;
    },
    async getResolution(did: string): Promise<{ document: unknown; metadata: { deactivated?: boolean } } | null> {
      if (did !== identity.did) return null;
      return { document, metadata: deactivated ? { deactivated: true } : {} };
    },
  };
  const resolver = new SeshatResolver({ sources: [source] });
  // The adapter a deployment hands to the suite is the one in `src/`, not one written here: a submission about an
  // adapter only the test has is a submission about the test.
  return seshatMethodUnderTest({
    known: identity.did,
    resolve: (did) => resolver.resolve(did) as never,
    deactivate: async () => {
      deactivated = true;
      // The resolver caches answers (R-052), so it would hand back the document it resolved a moment ago. A caller
      // that has just deactivated a DID has reason to doubt what it was told, which is what `clearCache` is for.
      // The window this closes is real and is stated in SPEC §12.63: an unrefreshed cache keeps answering for a
      // deactivated DID until its TTL runs out.
      resolver.clearCache();
    },
  });
}

test("the identifier a new identity carries is this build's own method name (R-003)", () => {
  // The naming decision is recorded under R-003: the method is `did:seshat`, and the second name the papers
  // use is a name for the same method rather than a second format. A change to the prefix is a change to every
  // identifier this build has ever issued, so it is asserted here and not left to the conformance suite.
  const identity = generateAgentIdentity();
  assert.match(identity.did, /^did:seshat:[0-9a-f]{64}$/, `a new identity's DID is ${identity.did}, not this method's`);
});

test("this build's method passes the suite, and the report says what it passed", async () => {
  const report = await runDidMethodConformance(await adapter());
  const failures = report.checks.filter((check) => check.status === "fail").map((check) => `${check.id}: ${check.detail}`);
  assert.equal(report.conforms, true, failures.join("; "));
  assert.ok(report.passed >= 10, `only ${report.passed} checks passed`);
  assert.equal(report.skipped, 0, "every check the suite has now runs against this method");
  assert.equal(report.passed, report.checks.length, "a check that did not pass is one the report has to name");
});

test("a method that answers with somebody else's document fails, and the report names the check", async () => {
  const method = await adapter();
  const broken: DidMethodUnderTest = {
    ...method,
    resolve: async (did) => {
      const resolved = await method.resolve(did);
      return { ...resolved, didDocument: resolved.didDocument === null ? null : { ...resolved.didDocument, id: "did:seshat:" + "1".repeat(64) } };
    },
  };
  const report = await runDidMethodConformance(broken);
  assert.equal(report.conforms, false);
  assert.ok(report.checks.some((check) => check.id === "document-id" && check.status === "fail"));
});

test("a method that says notFound for a malformed DID fails the check that tells the two apart", async () => {
  const method = await adapter();
  const sloppy: DidMethodUnderTest = {
    ...method,
    resolve: async (did) => {
      const resolved = await method.resolve(did);
      // A resolver that answers every unrecognised string with notFound loses the difference a caller needs.
      if (resolved.didResolutionMetadata.error === "invalidDid") {
        return { ...resolved, didResolutionMetadata: { ...resolved.didResolutionMetadata, error: "notFound" } };
      }
      return resolved;
    },
  };
  const report = await runDidMethodConformance(sloppy);
  assert.ok(report.checks.some((check) => check.id === "invalid-did" && check.status === "fail"));
});

test("the suite refuses a method name that is not a method name", async () => {
  const method = await adapter();
  await assert.rejects(() => runDidMethodConformance({ ...method, methodName: "Seshat" }), /a method name is lowercase letters and digits/);
});

test("R-067: the adapter is the one a deployment hands to the suite, and it refuses two ways of making the suite meaningless", async () => {
  const identity = generateAgentIdentity();
  const method = seshatMethodUnderTest({
    known: identity.did,
    resolve: async () => ({ didDocument: null, didResolutionMetadata: { error: "notFound" }, didDocumentMetadata: {} }),
  });

  // The defaults are this method's own: the identifier the suite must not resolve, and a string its syntax refuses.
  assert.equal(method.methodName, "seshat");
  assert.equal(method.unknown(), SESHAT_UNKNOWN_DID);
  assert.equal(method.malformed?.(), SESHAT_MALFORMED_DID);

  // A known DID that is not this method's would be resolved by a resolver that never sees a did:seshat identifier,
  // and a suite run against it reports passes about nothing.
  assert.throws(
    () => seshatMethodUnderTest({ known: "did:web:example.org", resolve: async () => ({ didDocument: null, didResolutionMetadata: {}, didDocumentMetadata: {} }) }),
    /must be a did:seshat identifier/,
  );

  // And an "unknown" DID that is the known one is the same failure from the other side: the check resolves it and
  // reports a pass that means nothing.
  assert.throws(
    () => seshatMethodUnderTest({ known: SESHAT_UNKNOWN_DID, resolve: async () => ({ didDocument: null, didResolutionMetadata: {}, didDocumentMetadata: {} }) }),
    /the unknown DID is the known one/,
  );
});
