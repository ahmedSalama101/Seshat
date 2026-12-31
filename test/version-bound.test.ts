// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A passport that carries its registry's binding is written as 1.2, and a verifier that does not implement 1.2 refuses
 * it by name (SECURITY: F1, F5).
 *
 * The failure this prevents is quiet: a verifier that ignores an unknown member reads a passport whose key nobody
 * bound and calls it checked. Refusing the version is louder and cheaper than being wrong.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  assemblePassport,
  generateAgentIdentity,
  sampleC1,
  sampleC2,
  SAMPLE_SCRIBE,
  SESHAT_VERSION,
  SESHAT_VERSION_BOUND,
  validatePassportMeta,
  verifyPassport,
  type PassportEnvelope,
} from "../src/index.js";

const NOW = new Date("2026-12-30T12:00:00.000Z");

async function build(options: { binding?: string } = {}): Promise<PassportEnvelope> {
  const subject = generateAgentIdentity();
  return await assemblePassport({
    subjectDid: subject.did,
    now: NOW,
    ...(options.binding !== undefined ? { registryBinding: options.binding } : {}),
    layers: [
      { layer: "C1_core_identity", payload: sampleC1(subject, SAMPLE_SCRIBE, NOW), issuerDid: subject.did, issuerRole: "agent", issuerKey: subject.keys.verification },
      { layer: "C2_technical_qualifications", payload: sampleC2(SAMPLE_SCRIBE, NOW, subject.did), issuerDid: subject.did, issuerRole: "agent", issuerKey: subject.keys.verification },
    ],
  });
}

test("a passport with no binding is written as 1.0 and verifies as unchecked, not invalid", async () => {
  const passport = await build();
  assert.equal(passport.passport_meta.seshat_version, SESHAT_VERSION);
  assert.equal(passport.registry_binding, undefined);
  const verdict = await verifyPassport(passport, { now: NOW, allowSelfIssuedLayers: ["C2_technical_qualifications"] });
  assert.equal(verdict.status, "valid-unchecked", JSON.stringify(verdict.errors));
  // Not valid: a 1.0 passport carries no binding, and a verdict whose key is not shown to belong to its identifier
  // is unchecked rather than valid. The word is not `invalid` - nothing was found wrong - and that is the line this
  // test holds. (SECURITY: F1, F5)
  assert.equal(verdict.valid, false);
});

test("a passport that carries a binding is written as 1.2", async () => {
  const passport = await build({ binding: "header.payload.signature" });
  assert.equal(passport.passport_meta.seshat_version, SESHAT_VERSION_BOUND);
  assert.equal(passport.seshat_passport_version, SESHAT_VERSION_BOUND);
  assert.equal(passport.registry_binding, "header.payload.signature");
});

test("a version this build does not implement is refused by name", async () => {
  // This is the path an older verifier takes on a 1.2 passport: it does not implement the version, and it says so
  // rather than reading the passport and dropping what it does not know.
  const passport = await build();
  const unknown = { ...passport, passport_meta: { ...passport.passport_meta, seshat_version: "1.3" } };
  const result = validatePassportMeta(unknown.passport_meta);
  assert.equal(result.ok, false);
  assert.match(JSON.stringify(result.issues), /unsupported version/);
  assert.match(JSON.stringify(result.issues), /1\.3/);
  const verdict = await verifyPassport(unknown, { now: NOW, allowSelfIssuedLayers: ["C2_technical_qualifications"] });
  assert.equal(verdict.status, "invalid");
  assert.ok(verdict.errors.some((error) => /1\.3/.test(error)), verdict.errors.join("; "));
});

test("the version and the member have to agree", async () => {
  // A binding in a 1.0 passport would be read by a verifier that knows only 1.0, which would ignore it.
  const withBinding = await build({ binding: "header.payload.signature" });
  // Both members are downgraded together, so this is the shape a bearer would build to slip a binding past a 1.0-only
  // verifier: the file is consistent with itself, and only the version/member rule catches it.
  const downgraded = {
    ...withBinding,
    seshat_passport_version: SESHAT_VERSION,
    passport_meta: { ...withBinding.passport_meta, seshat_version: SESHAT_VERSION },
  };
  const refused = await verifyPassport(downgraded, { now: NOW, allowSelfIssuedLayers: ["C2_technical_qualifications"] });
  assert.equal(refused.status, "invalid");
  assert.ok(
    refused.errors.some((error) => /carries a registry binding and is written as "1\.0"/.test(error)),
    refused.errors.join("; "),
  );

  // And a 1.2 passport that claims the version without the member is claiming a shape it does not have.
  const plain = await build();
  const claimed = {
    ...plain,
    seshat_passport_version: SESHAT_VERSION_BOUND,
    passport_meta: { ...plain.passport_meta, seshat_version: SESHAT_VERSION_BOUND },
  };
  const empty = await verifyPassport(claimed, { now: NOW, allowSelfIssuedLayers: ["C2_technical_qualifications"] });
  assert.equal(empty.status, "invalid");
  assert.ok(empty.errors.some((error) => /carries no registry binding/.test(error)), empty.errors.join("; "));
});
