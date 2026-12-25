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
  const source = new MemoryDidSource({ [identity.did]: document });
  const resolver = new SeshatResolver({ sources: [source] });
  return {
    methodName: "seshat",
    known: () => identity.did,
    unknown: () => `did:seshat:${"0".repeat(64)}`,
    malformed: () => "did:seshat:NOT-HEX",
    resolve: (did) => resolver.resolve(did) as never,
  };
}

test("this build's method passes the suite, and the report says what it passed", async () => {
  const report = await runDidMethodConformance(await adapter());
  const failures = report.checks.filter((check) => check.status === "fail").map((check) => `${check.id}: ${check.detail}`);
  assert.equal(report.conforms, true, failures.join("; "));
  assert.ok(report.passed >= 9, `only ${report.passed} checks ran`);
  assert.equal(report.skipped, 1, "deactivation is the one check this method does not offer");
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
