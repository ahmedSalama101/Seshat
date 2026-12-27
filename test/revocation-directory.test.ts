// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A public address for the revocation list.
 *
 * A list is only worth what a verifier can find, and a directory is only worth what it cannot claim.
 * So these tests are mostly about the claims a directory is not allowed to make: another host's list,
 * the same list twice, a size that is not a size, and a copy served somewhere else.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  REVOCATION_DIRECTORY_PATH,
  buildRevocationDirectory,
  findList,
  verifyRevocationDirectory,
  type RevocationListEntry,
} from "../src/revocation-directory.js";
import { generateAgentIdentity, type AgentIdentity } from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");
const registry: AgentIdentity = generateAgentIdentity();
const other: AgentIdentity = generateAgentIdentity();
const issuer = "https://registry.example";

const key = { keyId: registry.keys.verification.keyId, privateKeyJwk: registry.keys.verification.privateKeyJwk as unknown as Record<string, unknown> };
const resolveKey = (kid: string): Record<string, unknown> | null =>
  kid === `${registry.did}#${registry.keys.verification.keyId}` ? (registry.keys.verification.publicKeyJwk as unknown as Record<string, unknown>) : null;

function list(overrides: Partial<RevocationListEntry> = {}): RevocationListEntry {
  return {
    id: `${issuer}/statuslist`,
    url: `${issuer}/statuslist`,
    purpose: "revocation",
    size: 131072,
    updated_at: NOW.toISOString(),
    digest: "a".repeat(64),
    ...overrides,
  };
}

function directory(overrides: { lists?: RevocationListEntry[]; issuerUrl?: string } = {}): string {
  return buildRevocationDirectory({
    registryDid: registry.did,
    issuerUrl: overrides.issuerUrl ?? issuer,
    lists: overrides.lists ?? [list()],
    key,
    now: NOW,
  });
}

test("a directory verifies against the registry's key, from the host that published it", () => {
  const verdict = verifyRevocationDirectory(directory(), { resolveKey, fetchedFrom: issuer, registryDid: registry.did });
  assert.equal(verdict.valid, true, verdict.errors.join("; "));
  assert.equal(verdict.claims?.iss, registry.did);
  assert.equal(REVOCATION_DIRECTORY_PATH, "/.well-known/seshat-revocations.json");
  assert.equal(findList(verdict.claims!, `${issuer}/statuslist`)?.size, 131072);
  assert.equal(findList(verdict.claims!, `${issuer}/other`), null);
});

test("a list on another host is refused: a registry cannot borrow another's revocations", () => {
  assert.throws(
    () => directory({ lists: [list({ id: "https://elsewhere.example/statuslist", url: "https://elsewhere.example/statuslist" })] }),
    /is not this directory's origin/,
  );
});

test("a list URL over http, with a query, or with a fragment is refused", () => {
  assert.throws(() => directory({ lists: [list({ url: "http://registry.example/statuslist" })] }), /served over https/);
  assert.throws(() => directory({ lists: [list({ url: `${issuer}/statuslist?v=1` })] }), /no query and no fragment/);
  assert.throws(() => directory({ lists: [list({ url: `${issuer}/statuslist#top` })] }), /no query and no fragment/);
});

test("the same list twice, an empty directory, or a size that is not one is refused at signing", () => {
  assert.throws(() => directory({ lists: [list(), list()] }), /lists .* twice/);
  assert.throws(() => directory({ lists: [] }), /tells a reader nothing/);
  assert.throws(() => directory({ lists: [list({ size: 0 })] }), /positive whole number/);
  assert.throws(() => directory({ lists: [list({ size: 1.5 })] }), /positive whole number/);
  assert.throws(() => directory({ lists: [list({ digest: "not-a-digest" })] }), /64 lowercase hex/);
  assert.throws(() => directory({ lists: [list({ purpose: "other" as never })] }), /purpose must be/);
  assert.throws(() => directory({ issuerUrl: "http://registry.example" }), /server identifier/);
});

test("a directory served from somewhere else is refused, even with a valid signature", () => {
  const signed = directory();
  const verdict = verifyRevocationDirectory(signed, { resolveKey, fetchedFrom: "https://evil.example" });
  assert.equal(verdict.valid, false);
  assert.ok(verdict.errors.some((problem) => problem.includes("was fetched from")), verdict.errors.join("; "));
});

test("a directory about another registry is not an answer to this one", () => {
  const verdict = verifyRevocationDirectory(directory(), { resolveKey, registryDid: other.did });
  assert.equal(verdict.valid, false);
  assert.ok(verdict.errors.some((problem) => problem.includes("not ")), verdict.errors.join("; "));
});

test("a directory signed by another key, or typed as something else, is refused", () => {
  const forged = buildRevocationDirectory({
    registryDid: registry.did,
    issuerUrl: issuer,
    lists: [list()],
    key: { keyId: key.keyId, privateKeyJwk: other.keys.verification.privateKeyJwk as unknown as Record<string, unknown> },
    now: NOW,
  });
  const forgedVerdict = verifyRevocationDirectory(forged, { resolveKey });
  assert.equal(forgedVerdict.valid, false);
  assert.ok(forgedVerdict.errors.includes("the directory's signature does not verify"), forgedVerdict.errors.join("; "));

  const [header, payload, signature] = directory().split(".");
  const retyped = Buffer.from(JSON.stringify({ ...(JSON.parse(Buffer.from(header as string, "base64url").toString("utf8")) as object), typ: "JWT" })).toString("base64url");
  const verdict = verifyRevocationDirectory(`${retyped}.${payload}.${signature}`, { resolveKey });
  assert.equal(verdict.valid, false);
  assert.ok(verdict.errors.some((problem) => problem.includes("seshat-revocation-directory+jwt")), verdict.errors.join("; "));
});

test("a directory edited after signing is refused, field by field", () => {
  const signed = directory();
  const [header, payload, signature] = signed.split(".");
  const claims = JSON.parse(Buffer.from(payload as string, "base64url").toString("utf8")) as { lists: RevocationListEntry[] };
  const shortened = Buffer.from(JSON.stringify({ ...claims, lists: [{ ...claims.lists[0], size: 8 }] })).toString("base64url");
  const verdict = verifyRevocationDirectory(`${header}.${shortened}.${signature}`, { resolveKey });
  assert.equal(verdict.valid, false);
  assert.ok(verdict.errors.includes("the directory's signature does not verify"), verdict.errors.join("; "));
});

test("a suspension list and a revocation list can be published side by side", () => {
  const signed = directory({
    lists: [list(), list({ id: `${issuer}/suspensions`, url: `${issuer}/suspensions`, purpose: "suspension", digest: "b".repeat(64) })],
  });
  const verdict = verifyRevocationDirectory(signed, { resolveKey });
  assert.equal(verdict.valid, true, verdict.errors.join("; "));
  assert.equal(verdict.claims?.lists.length, 2);
  assert.equal(findList(verdict.claims!, `${issuer}/suspensions`)?.purpose, "suspension");
});
