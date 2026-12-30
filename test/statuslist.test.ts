// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Status lists: revocation a verifier checks at verification time, and the fail-closed rule
 * that makes it mean something.
 */

import { listenForTest, closeServerForTest } from "./fixtures/io.js";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createServer } from "node:http";
import test from "node:test";
import {
  assemblePassport,
  bitAt,
  cardsFromPassports,
  ChainStatusListFetcher,
  checkStatusEntry,
  decodeBitstring,
  decodeStatusListCredential,
  encodeBitstring,
  FileStatusListFetcher,
  generateAgentIdentity,
  HttpStatusListFetcher,
  emptyRevocationList,
  formatPolicy,
  formatVerifyReport,
  issueStatusListCredential,
  MemoryStatusListFetcher,
  revokedIndexes,
  revokeInList,
  SAMPLE_SCRIBE,
  sampleC1,
  sampleC2,
  setBit,
  statusEntry,
  statusListFileName,
  verifyPassport,
  verifyStatusListCredential,
  type AgentIdentity,
  type PassportEnvelope,
} from "../src/index.js";
import { registryBindingFixture } from "./fixtures/binding.js";

/** A real HTTP server answering one status, so the fetcher is tested against the wire. */
async function withListServer<T>(status: number, body: string, run: (url: string) => Promise<T>): Promise<T> {
  const server = createServer((_request, response) => {
    response.writeHead(status, { "content-type": "application/vc+jwt" });
    response.end(body);
  });
  await listenForTest(server);
  const address = server.address();
  const port = typeof address === "object" && address ? address.port : 0;
  try {
    return await run(`http://127.0.0.1:${port}/statuslist`);
  } finally {
    await closeServerForTest(server);
  }
}

const NOW = new Date("2026-12-14T10:00:00.000Z");
// A valid verdict now needs the registry's own statement that a key is its DID's: a passport with no binding is
// `valid-unchecked` and `valid` is false. Every passport in this file is homed at one fixture registry that signed a
// binding for its key, and every verification pins that key, so what each test asserts is still the rule it is about.
const REGISTRY = await registryBindingFixture(NOW);
const BINDING_KEYS = REGISTRY.registryBindingKeys;

/** Assemble a passport whose key the fixture registry bound, so the verdict it earns can be valid. */
async function assemble(options: Parameters<typeof assemblePassport>[0]): Promise<Awaited<ReturnType<typeof assemblePassport>>> {
  const c1 = options.layers.find((layer) => layer.layer === "C1_core_identity");
  const key = (c1?.payload as { cryptographic_keys?: { verification_key?: { public_key_multibase?: string } } } | undefined)
    ?.cryptographic_keys?.verification_key?.public_key_multibase;
  const registryBinding =
    typeof options.subjectDid === "string" && typeof key === "string"
      ? await REGISTRY.bindingForKey(options.subjectDid, key)
      : undefined;
  return await assemblePassport({
    ...options,
    homeRegistry: options.homeRegistry ?? REGISTRY.registryDid,
    ...(registryBinding === undefined ? {} : { registryBinding }),
  });
}

/** The verifier this file uses: the real one, with the fixture registry's key pinned. */
function verifyBound(passport: Awaited<ReturnType<typeof assemblePassport>>, options: Parameters<typeof verifyPassport>[1] = {}) {
  return verifyPassport(passport, { ...options, registryBindingKeys: BINDING_KEYS });
}

function bits(size: number): Uint8Array {
  return new Uint8Array(size / 8);
}

test("the bitstring round-trips, and bit i is the MSB-first bit of byte i/8", () => {
  const raw = bits(64);
  setBit(raw, 0, true);
  setBit(raw, 9, true);
  setBit(raw, 63, true);
  // The order SPEC §9.1 and status-list-encoding.json pin: 0x80 >> (i % 8).
  assert.equal(raw[0], 0b10000000);
  assert.equal(raw[1], 0b01000000);
  assert.equal(raw[7], 0b00000001);

  const decoded = decodeBitstring(encodeBitstring(raw));
  assert.deepEqual(Array.from(decoded), Array.from(raw));
  assert.equal(bitAt(decoded, 0), true);
  assert.equal(bitAt(decoded, 1), false);
  assert.equal(bitAt(decoded, 9), true);
  assert.equal(bitAt(decoded, 63), true);
  assert.throws(() => bitAt(decoded, 64), /outside a list/);
});

test("a status list verifies, and its bits say who is revoked", async () => {
  const issuer = generateAgentIdentity();
  const listId = `${issuer.did}#statuslist`;
  const credential = await issueStatusListCredential({
      serial: 1,
    issuerDid: issuer.did,
    issuerKey: issuer.keys.verification,
    id: listId,
    size: 64,
    revoked: [3],
    now: NOW,
  });
  const passport = await assemble({
    subjectDid: issuer.did,
    now: NOW,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(issuer, SAMPLE_SCRIBE, NOW),
        issuerDid: issuer.did,
        issuerRole: "agent",
        issuerKey: issuer.keys.verification,
      },
    ],
  });
  const verdict = await verifyStatusListCredential({
    credential,
    ctx: { cards: cardsFromPassports(passport) },
    now: NOW,
  });
  assert.equal(verdict.valid, true, verdict.errors.join("; "));
  assert.equal(verdict.list?.id, listId);
  assert.deepEqual(revokedIndexes(verdict.list as NonNullable<typeof verdict.list>), [3]);
  const short = await issueStatusListCredential({
    serial: 2,
    issuerDid: issuer.did,
    issuerKey: issuer.keys.verification,
    id: listId,
    size: 8,
    revoked: [3],
    now: NOW,
  });
  const shortVerdict = await verifyStatusListCredential({
    credential: short,
    ctx: { cards: cardsFromPassports(passport) },
    now: NOW,
  });
  assert.equal(shortVerdict.valid, true, shortVerdict.errors.join("; "));
  assert.equal(shortVerdict.list?.size, 8);
});

test("an entry pointing at a clear bit is valid, and at a set bit is revoked", async () => {
  const issuer = generateAgentIdentity();
  const passport = await assemble({
    subjectDid: issuer.did,
    now: NOW,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(issuer, SAMPLE_SCRIBE, NOW),
        issuerDid: issuer.did,
        issuerRole: "agent",
        issuerKey: issuer.keys.verification,
      },
    ],
  });
  const cards = cardsFromPassports(passport);
  const listId = `${issuer.did}#statuslist`;
  const list = await issueStatusListCredential({ serial: 1,
    issuerDid: issuer.did,
    issuerKey: issuer.keys.verification,
    id: listId,
    size: 64,
    revoked: [7],
    now: NOW,
  });
  const fetcher = new MemoryStatusListFetcher({ [listId]: list });

  const clean = await checkStatusEntry({ entry: statusEntry(listId, 2), fetcher, ctx: { cards }, now: NOW });
  assert.equal(clean.state, "valid");

  const revoked = await checkStatusEntry({ entry: statusEntry(listId, 7), fetcher, ctx: { cards }, now: NOW });
  assert.equal(revoked.state, "revoked");
  assert.match(revoked.detail, /bit 7/);
});

async function workerWithStatus(options: { revokedIndex?: number; listPresent?: boolean } = {}) {
  const issuer = generateAgentIdentity();
  const worker = generateAgentIdentity();
  const listId = `${issuer.did}#statuslist`;
  const list = await issueStatusListCredential({ serial: 1,
    issuerDid: issuer.did,
    issuerKey: issuer.keys.verification,
    id: listId,
    size: 64,
    revoked: options.revokedIndex === undefined ? [] : [options.revokedIndex],
    now: NOW,
  });
  const issuerPassport = await assemble({
    subjectDid: issuer.did,
    now: NOW,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(issuer, SAMPLE_SCRIBE, NOW),
        issuerDid: issuer.did,
        issuerRole: "agent",
        issuerKey: issuer.keys.verification,
      },
    ],
  });
  const passport = await assemble({
    subjectDid: worker.did,
    now: NOW,
    // The list is the issuer's, and the passport says so: a DID with no declared home would be
    // choosing its own revocation authority (SECURITY-REVIEW-CRYPTO-STATE 8).
    homeRegistry: issuer.did,
    issuerCards: { [issuer.did]: issuerPassport.credentials.C1_core_identity as string },
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(worker, SAMPLE_SCRIBE, NOW),
        issuerDid: worker.did,
        issuerRole: "agent",
        issuerKey: worker.keys.verification,
        credentialStatus: statusEntry(listId, 5),
      },
      {
        layer: "C2_technical_qualifications",
        payload: sampleC2(SAMPLE_SCRIBE, NOW, issuer.did),
        issuerDid: issuer.did,
        issuerRole: "guild",
        issuerKey: issuer.keys.verification,
        credentialStatus: statusEntry(listId, 6),
      },
    ],
  });
  const fetcher = options.listPresent === false ? new MemoryStatusListFetcher() : new MemoryStatusListFetcher({ [listId]: list });
  return { issuer, worker, listId, list, passport, fetcher };
}

test("a passport whose status lists check out is not unchecked for want of a revocation path", async () => {
  const { passport, fetcher } = await workerWithStatus();
  const result = await verifyBound(passport, { statusLists: fetcher, now: NOW });
  // The subject of this test is the status-list path, and that is what it asserts: the lists were read and passed,
  // so the verdict is not unchecked for want of one. It is not valid for the other reason - this passport names no
  // home registry and carries no binding - which the check says in its own words. (SECURITY: F1, F5)
  assert.equal(result.status, "valid-unchecked", result.errors.join("\n"));
  assert.equal(result.valid, false);
  assert.ok(result.checks.some((check) => check.id === "status-lists" && check.status === "pass"));
  assert.equal(result.revocation_consulted, true);
  assert.equal(result.checks.find((check) => check.id === "registry-binding")?.status, "skipped");
});

test("a declared status entry that was never read leaves the passport unchecked, whatever the local list says", async () => {
  // The combination that produced the argument in the twelfth pass: a local revocation list that
  // passes, and a declared status entry nobody consulted. The local list answers what this operator
  // has decided to distrust; it cannot stand in for the issuer's own revocation mechanism being
  // read, so the word at the top is valid-unchecked and the STATUS line shows both paths.
  const { passport } = await workerWithStatus();
  const result = await verifyBound(passport, {
    revocations: emptyRevocationList(NOW),
    allowUncheckedRevocation: true,
    now: NOW,
  });
  assert.equal(result.status, "valid-unchecked", result.errors.join("\n"));
  assert.equal(result.checks.find((check) => check.id === "revocation")?.status, "pass", "the local list was read and passed");
  assert.equal(result.checks.find((check) => check.id === "status-lists")?.status, "skipped");
  const policy = formatPolicy(result.policy).join("\n");
  assert.match(policy, /^STATUS {6}local revocation list checked, status lists no, lists skipped yes$/m, policy);
  assert.match(
    formatVerifyReport(result).split("\n")[0] ?? "",
    /^VERDICT {2}VALID \(not fully checked\)/,
    "the word at the top says so too",
  );
});

test("the verdict prints the freshness policy it applied and the oldest list age it measured", async () => {
  // Twelfth pass: a three-second-old list under a one-hour policy and a ten-hour-old list under no
  // policy read the same, although the verifier had measured the age in both cases. The numbers go
  // in the verdict; the operator decides what they mean.
  const { passport, fetcher } = await workerWithStatus();
  const noPolicy = await verifyBound(passport, { statusLists: fetcher, now: NOW });
  assert.equal(noPolicy.freshness.maxAgeSeconds, null, "no policy is a fact, printed as null");
  assert.equal(typeof noPolicy.freshness.oldestListAgeSeconds, "number", JSON.stringify(noPolicy.freshness));
  assert.ok((noPolicy.freshness.oldestListAgeSeconds ?? -1) >= 0);

  const policy = await verifyBound(passport, {
    statusLists: fetcher,
    now: NOW,
    maxStatusListAgeSeconds: 3600,
  });
  assert.equal(policy.freshness.maxAgeSeconds, 3600);
  assert.equal(typeof policy.freshness.oldestListAgeSeconds, "number");
});

test("a revoked credential makes the passport invalid", async () => {
  const { passport, fetcher } = await workerWithStatus({ revokedIndex: 5 });
  const result = await verifyBound(passport, { statusLists: fetcher, now: NOW });
  assert.equal(result.valid, false);
  const layerErrors = result.layers.flatMap((layer) => layer.errors);
  assert.ok(layerErrors.some((error) => /status-list: revoked/.test(error)), layerErrors.join("\n"));
});

test("an unreachable status list fails closed instead of passing", async () => {
  const { passport, fetcher } = await workerWithStatus({ listPresent: false });
  const result = await verifyBound(passport, { statusLists: fetcher, now: NOW });
  assert.equal(result.valid, false);
  const layerErrors = result.layers.flatMap((layer) => layer.errors);
  assert.ok(layerErrors.some((error) => /no source holds the status list/.test(error)), layerErrors.join("\n"));
});

test("a verifier given no fetcher at all refuses a credential that declares a status list", async () => {
  const { passport } = await workerWithStatus();
  const strict = await verifyBound(passport, { now: NOW });
  assert.equal(strict.valid, false);
  const strictLayerErrors = strict.layers.flatMap((layer) => layer.errors);
  assert.ok(strictLayerErrors.some((error) => /no way to reach it/.test(error)), strictLayerErrors.join("\n"));

  // The old, weaker behaviour is still available, but it has to be asked for by name.
  const lenient = await verifyBound(passport, { now: NOW, allowUncheckedRevocation: true });
  // Unchecked revocation is accepted by name, and the verdict is still not valid: nothing bound this passport's key
  // to its identifier. (SECURITY: F1, F5)
  assert.equal(lenient.valid, false, lenient.errors.join("\n"));
  assert.equal(lenient.status, "valid-unchecked");
  assert.ok(lenient.checks.some((check) => check.id === "status-lists" && check.status === "skipped"));
});

test("a tampered status list is rejected, not read as all-clear", async () => {
  const { passport, list, listId, issuer } = await workerWithStatus();
  // Flip a bit in the encoded list without re-signing: the payload no longer matches the JWS.
  const payload = decodeStatusListCredential(list);
  const tamperedBits = decodeBitstring(payload.credentialSubject.encodedList);
  // Revoke the worker by editing the bit without re-signing the list: an attacker's move.
  setBit(tamperedBits, 5, true);
  const parts = list.split(".");
  const edited = {
    ...payload,
    credentialSubject: { ...payload.credentialSubject, encodedList: encodeBitstring(tamperedBits) },
  };
  const tampered = [parts[0], Buffer.from(JSON.stringify(edited)).toString("base64url"), parts[2]].join(".");
  const result = await verifyBound(passport, {
    statusLists: new MemoryStatusListFetcher({ [listId]: tampered }),
    now: NOW,
  });
  assert.equal(result.valid, false);
  const layerErrors = result.layers.flatMap((layer) => layer.errors);
  assert.ok(layerErrors.some((error) => /did not verify/.test(error)), layerErrors.join("\n"));

  // Sanity: the untampered list with the same issuer still verifies.
  const clean = await verifyStatusListCredential({
    credential: list,
    ctx: { cards: cardsFromPassports(await assemble({
      subjectDid: issuer.did,
      now: NOW,
      layers: [{
        layer: "C1_core_identity",
        payload: sampleC1(issuer, SAMPLE_SCRIBE, NOW),
        issuerDid: issuer.did,
        issuerRole: "agent",
        issuerKey: issuer.keys.verification,
      }],
    })) },
    now: NOW,
  });
  assert.equal(clean.valid, true);
});

test("a status list whose issuer has no card cannot be checked, so it fails", async () => {
  const issuer = generateAgentIdentity();
  const listId = `${issuer.did}#statuslist`;
  const list = await issueStatusListCredential({ serial: 1,
    issuerDid: issuer.did,
    issuerKey: issuer.keys.verification,
    id: listId,
    size: 64,
    now: NOW,
  });
  const verdict = await verifyStatusListCredential({ credential: list, ctx: { cards: {} }, now: NOW });
  assert.equal(verdict.valid, false);
  assert.ok(verdict.errors.some((error) => /no C1 credential/.test(error)));
});

test("an expired status list is not used", async () => {
  const issuer = generateAgentIdentity();
  const listId = `${issuer.did}#statuslist`;
  const passport = await assemble({
    subjectDid: issuer.did,
    now: NOW,
    layers: [{
      layer: "C1_core_identity",
      payload: sampleC1(issuer, SAMPLE_SCRIBE, NOW),
      issuerDid: issuer.did,
      issuerRole: "agent",
      issuerKey: issuer.keys.verification,
    }],
  });
  const list = await issueStatusListCredential({ serial: 1,
    issuerDid: issuer.did,
    issuerKey: issuer.keys.verification,
    id: listId,
    size: 64,
    now: NOW,
    validForSeconds: 60,
  });
  const verdict = await verifyStatusListCredential({
    credential: list,
    ctx: { cards: cardsFromPassports(passport) },
    now: new Date(NOW.getTime() + 3600 * 1000),
  });
  assert.equal(verdict.valid, false);
  assert.ok(verdict.errors.some((error) => /expired/.test(error)));
});

test("an index outside the list is an error, not a silent not-revoked", async () => {
  const issuer = generateAgentIdentity();
  const listId = `${issuer.did}#statuslist`;
  const passport = await assemble({
    subjectDid: issuer.did,
    now: NOW,
    layers: [{
      layer: "C1_core_identity",
      payload: sampleC1(issuer, SAMPLE_SCRIBE, NOW),
      issuerDid: issuer.did,
      issuerRole: "agent",
      issuerKey: issuer.keys.verification,
    }],
  });
  const list = await issueStatusListCredential({ serial: 1,
    issuerDid: issuer.did,
    issuerKey: issuer.keys.verification,
    id: listId,
    size: 64,
    now: NOW,
  });
  const result = await checkStatusEntry({
    entry: statusEntry(listId, 500),
    fetcher: new MemoryStatusListFetcher({ [listId]: list }),
    ctx: { cards: cardsFromPassports(passport) },
    now: NOW,
  });
  assert.equal(result.state, "invalid");
  assert.match(result.detail, /outside a list/);
});

test("a list served under the wrong identifier is refused", async () => {
  const issuer = generateAgentIdentity();
  const passport = await assemble({
    subjectDid: issuer.did,
    now: NOW,
    layers: [{
      layer: "C1_core_identity",
      payload: sampleC1(issuer, SAMPLE_SCRIBE, NOW),
      issuerDid: issuer.did,
      issuerRole: "agent",
      issuerKey: issuer.keys.verification,
    }],
  });
  const list = await issueStatusListCredential({ serial: 1,
    issuerDid: issuer.did,
    issuerKey: issuer.keys.verification,
    id: `${issuer.did}#statuslist`,
    size: 64,
    now: NOW,
  });
  const result = await checkStatusEntry({
    entry: statusEntry(`${issuer.did}#other-list`, 0),
    fetcher: new MemoryStatusListFetcher({ [`${issuer.did}#other-list`]: list }),
    ctx: { cards: cardsFromPassports(passport) },
    now: NOW,
  });
  assert.equal(result.state, "invalid");
  assert.match(result.detail, /is actually/);
});

test("revoking through the CLI helper re-signs the list and flips the bit", async () => {
  const issuer = generateAgentIdentity();
  const listId = `${issuer.did}#statuslist`;
  const list = await issueStatusListCredential({ serial: 1,
    issuerDid: issuer.did,
    issuerKey: issuer.keys.verification,
    id: listId,
    size: 64,
    now: NOW,
  });
  const next = await revokeInList({
    credential: list,
    index: 11,
    issuerDid: issuer.did,
    issuerKey: issuer.keys.verification,
    now: NOW,
  });
  const payload = decodeStatusListCredential(next);
  const decoded = decodeBitstring(payload.credentialSubject.encodedList);
  assert.equal(bitAt(decoded, 11), true);
  assert.equal(bitAt(decoded, 10), false);
});

test("file and http fetchers behave: a file round-trips, 404 is a miss, 500 is an error", async () => {
  const issuer = generateAgentIdentity();
  const listId = `${issuer.did}#statuslist`;
  const list = await issueStatusListCredential({ serial: 1,
    issuerDid: issuer.did,
    issuerKey: issuer.keys.verification,
    id: listId,
    size: 64,
    now: NOW,
  });
  const dir = mkdtempSync(join(tmpdir(), "seshat-status-"));
  try {
    writeFileSync(join(dir, statusListFileName(listId)), list);
    const file = new FileStatusListFetcher(dir);
    assert.equal(await file.fetch(listId), list);
    assert.equal(await file.fetch(`${issuer.did}#missing`), null);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }

  const ok = await withListServer(200, list, async (url) => new HttpStatusListFetcher().fetch(url));
  assert.equal(ok, list);
  const missing = await withListServer(404, "", async (url) => new HttpStatusListFetcher().fetch(url));
  assert.equal(missing, null);
  await assert.rejects(
    () => withListServer(500, "", async (url) => new HttpStatusListFetcher().fetch(url)),
    /500/,
  );
});

test("a chain fetcher falls through to the source that has the list", async () => {
  const issuer = generateAgentIdentity();
  const listId = `${issuer.did}#statuslist`;
  const list = await issueStatusListCredential({ serial: 1,
    issuerDid: issuer.did,
    issuerKey: issuer.keys.verification,
    id: listId,
    size: 64,
    now: NOW,
  });
  const chain = new ChainStatusListFetcher([new MemoryStatusListFetcher(), new MemoryStatusListFetcher({ [listId]: list })]);
  assert.equal(await chain.fetch(listId), list);
  assert.equal(await chain.fetch(`${issuer.did}#absent`), null);
});

test("a status list is only as good as its signature: a swapped issuer is caught", async () => {
  const real = generateAgentIdentity();
  const impostor = generateAgentIdentity();
  const listId = `${real.did}#statuslist`;
  const list = await issueStatusListCredential({ serial: 1,
    issuerDid: real.did,
    issuerKey: real.keys.verification,
    id: listId,
    size: 64,
    now: NOW,
  });
  const realPassport = await assemble({
    subjectDid: real.did,
    now: NOW,
    layers: [{
      layer: "C1_core_identity",
      payload: sampleC1(real, SAMPLE_SCRIBE, NOW),
      issuerDid: real.did,
      issuerRole: "agent",
      issuerKey: real.keys.verification,
    }],
  });
  const impostorPassport = await assemble({
    subjectDid: impostor.did,
    now: NOW,
    layers: [{
      layer: "C1_core_identity",
      payload: sampleC1(impostor, SAMPLE_SCRIBE, NOW),
      issuerDid: impostor.did,
      issuerRole: "agent",
      issuerKey: impostor.keys.verification,
    }],
  });
  const parts = list.split(".");
  const payload = decodeStatusListCredential(list);
  const forged = [parts[0], Buffer.from(JSON.stringify({ ...payload, iss: impostor.did })).toString("base64url"), parts[2]].join(".");
  const cards = { ...cardsFromPassports(realPassport), ...cardsFromPassports(impostorPassport) };
  const verdict = await verifyStatusListCredential({ credential: forged, ctx: { cards }, now: NOW });
  assert.equal(verdict.valid, false);
});

test("a passport that declares no status list is unaffected", async () => {
  const identity: AgentIdentity = generateAgentIdentity();
  const passport: PassportEnvelope = await assemble({
    subjectDid: identity.did,
    now: NOW,
    layers: [{
      layer: "C1_core_identity",
      payload: sampleC1(identity, SAMPLE_SCRIBE, NOW),
      issuerDid: identity.did,
      issuerRole: "agent",
      issuerKey: identity.keys.verification,
    }],
  });
  const result = await verifyBound(passport, { now: NOW });
  assert.equal(result.valid, true, result.errors.join("\n"));
  assert.ok(result.checks.some((check) => check.id === "status-lists" && check.status === "skipped"));
});

/**
 * The defect this fixes: `setBit` and `bitAt` counted from the least significant bit while SPEC
 * §9.1 and `status-list-encoding.json` count from the most significant one. A credential revoked
 * at index 17 had its bit set at 22 by the specification's arithmetic, so a conforming verifier
 * read it as clear. The encoder's bytes are compared with the vector's own mask, not with the
 * library's, so the two cannot drift back together.
 */
test("a credential revoked at index 17 reads revoked, at the bit the specification names", async () => {
  const issuer = generateAgentIdentity();
  const listId = `${issuer.did}#statuslist`;
  const credential = await issueStatusListCredential({
    issuerDid: issuer.did,
    issuerKey: issuer.keys.verification,
    size: 64,
    revoked: [17],
    id: listId,
    serial: 1,
    now: NOW,
  });
  const payload = decodeStatusListCredential(credential);
  const raw = decodeBitstring(payload.credentialSubject.encodedList);
  assert.equal(raw[17 >> 3], 0x80 >> (17 % 8), "the encoder sets the bit the specification names");
  assert.equal(bitAt(raw, 17), true);
  assert.equal(bitAt(raw, 22), false, "the bit the old order would have set is clear");

  // And the verifier agrees: a credential whose entry names index 17 fails against this list.
  const subject = generateAgentIdentity();
  const entry = statusEntry(listId, 17);
  const passport = await assemble({
    subjectDid: issuer.did,
    now: NOW,
    layers: [{
      layer: "C1_core_identity",
      payload: sampleC1(issuer, SAMPLE_SCRIBE, NOW),
      issuerDid: issuer.did,
      issuerRole: "agent",
      issuerKey: issuer.keys.verification,
    }],
  });
  const cards = cardsFromPassports(passport);
  const verdict = await verifyStatusListCredential({ credential, ctx: { cards }, now: NOW });
  assert.equal(verdict.valid, true, verdict.errors.join("; "));
  const checked = await checkStatusEntry({
    entry,
    fetcher: new MemoryStatusListFetcher({ [listId]: credential }),
    ctx: { cards },
    subjectDid: subject.did,
    now: NOW,
  });
  assert.equal(checked.state, "revoked", `index 17 must read revoked: ${checked.detail}`);
});

/**
 * The published schema is the contract, and the verifier used to be looser than it: `jti` could be
 * absent or empty, `iat` and `nbf` could be missing or fractional, `serial` could be zero, the
 * credential subject could be any type, and a list could be signed by an assertion key. A list that
 * does not meet the schema is not a list this protocol defines, and reading a bit out of one is
 * reading a bit out of something nobody specified.
 */
test("a status list that does not meet the published schema is refused", async () => {
  const { CompactSign } = await import("jose");
  const { signingKey } = await import("../src/keys.js");
  const { keyIdFor } = await import("../src/index.js");
  const identity = generateAgentIdentity();
  const at = Math.floor(NOW.getTime() / 1000);
  const good = decodeStatusListCredential(await issueStatusListCredential({
    serial: 1, issuerDid: identity.did, issuerKey: identity.keys.verification, size: 64, now: NOW,
  }));
  const payload = (overrides: Record<string, unknown> = {}): Record<string, unknown> => ({
    iss: identity.did,
    jti: `${identity.did}#statuslist`,
    nbf: at,
    iat: at,
    exp: at + 3600,
    seshat: { type: ["VerifiableCredential", "BitstringStatusListCredential"], context: ["https://www.w3.org/2018/credentials/v1"], statusPurpose: "revocation" },
    credentialSubject: {
      id: `${identity.did}#statuslist#list`,
      type: "BitstringStatusList",
      statusPurpose: "revocation",
      encodedList: good.credentialSubject.encodedList,
      serial: 1,
    },
    ...overrides,
  });
  const sign = async (body: Record<string, unknown>, fragment = "verification-1"): Promise<string> => {
    const key = fragment === "assertion-1" ? identity.keys.assertion : identity.keys.verification;
    return await new CompactSign(new TextEncoder().encode(JSON.stringify(body)))
      .setProtectedHeader({ alg: "EdDSA", typ: "JWT", kid: keyIdFor(identity.did, fragment) })
      .sign(await signingKey(key));
  };
  const cards = cardsFromPassports(await assemble({
    subjectDid: identity.did,
    now: NOW,
    layers: [{
      layer: "C1_core_identity",
      payload: sampleC1(identity, SAMPLE_SCRIBE, NOW),
      issuerDid: identity.did,
      issuerRole: "agent",
      issuerKey: identity.keys.verification,
    }],
  }));
  const verdictFor = async (credential: string) =>
    await verifyStatusListCredential({ credential, ctx: { cards }, now: NOW });

  // The shape this test builds is valid, so every refusal below is about the one thing changed.
  assert.equal((await verdictFor(await sign(payload()))).valid, true);

  const missingJti = payload();
  delete missingJti.jti;
  assert.equal((await verdictFor(await sign(missingJti))).valid, false, "a list with no jti names nothing");

  assert.equal((await verdictFor(await sign(payload({ jti: "" })))).valid, false, "an empty jti names nothing");

  const noNbf = payload();
  delete noNbf.nbf;
  assert.equal((await verdictFor(await sign(noNbf))).valid, false, "a list with no nbf is not a credential the schema defines");

  const fractionalIat = payload({ iat: at + 0.5 });
  assert.equal((await verdictFor(await sign(fractionalIat))).valid, false, "iat is an integer number of seconds");

  assert.equal(
    (await verdictFor(await sign(payload({ credentialSubject: { ...(payload().credentialSubject as object), serial: 0 } })))).valid,
    false,
    "a serial starts at 1",
  );
  assert.equal(
    (await verdictFor(await sign(payload({ credentialSubject: { ...(payload().credentialSubject as object), type: "SomethingElse" } })))).valid,
    false,
    "the credential subject is a BitstringStatusList",
  );
  assert.equal(
    (await verdictFor(await sign(payload(), "assertion-1"))).valid,
    false,
    "a status list is signed by the verification key, not the assertion key",
  );
});

test("a list issued without a serial still verifies, and an entry names its own list and index", async () => {
  // `issueStatusListCredential` used to leave `serial` out when the caller gave none, which produced
  // a list its own verifier refuses: an issuer could not publish a first list through the API.
  const identity = generateAgentIdentity();
  const listId = `${identity.did}#statuslist`;
  const credential = await issueStatusListCredential({ issuerDid: identity.did, issuerKey: identity.keys.verification, size: 64, now: NOW });
  const cards = cardsFromPassports(await assemble({
    subjectDid: identity.did,
    now: NOW,
    layers: [{
      layer: "C1_core_identity",
      payload: sampleC1(identity, SAMPLE_SCRIBE, NOW),
      issuerDid: identity.did,
      issuerRole: "agent",
      issuerKey: identity.keys.verification,
    }],
  }));
  const verdict = await verifyStatusListCredential({ credential, ctx: { cards }, now: NOW });
  assert.equal(verdict.valid, true, verdict.errors.join("; "));

  const fetcher = new MemoryStatusListFetcher({ [listId]: credential });
  const ctx = { cards };

  // An entry whose id does not name this list and this index is not an entry for this bit.
  const wrongId = await checkStatusEntry({
    entry: { ...statusEntry(listId, 3), id: `${listId}#4` }, fetcher, ctx, subjectDid: identity.did, now: NOW,
  });
  assert.equal(wrongId.state, "invalid", wrongId.detail);
  assert.match(wrongId.detail, /id|names/);

  // A leading zero is not the index the schema defines, even though Number() reads it as one.
  const leadingZero = await checkStatusEntry({
    entry: { ...statusEntry(listId, 3), statusListIndex: "03" }, fetcher, ctx, subjectDid: identity.did, now: NOW,
  });
  assert.equal(leadingZero.state, "invalid", leadingZero.detail);
});

/**
 * A serial is a number; a list is content. A verifier that remembers only the number accepts a
 * different list at a serial it has already read, which is a forked or edited list wearing the serial
 * of the one it replaced. The digest is what tells the two apart, and it is kept per issuer beside the
 * serial, exactly as the trust-list memory keeps it.
 */
test("a different list at a serial this verifier already read is refused", async () => {
  const issuer = generateAgentIdentity();
  const subject = generateAgentIdentity();
  const listId = `${issuer.did}#statuslist`;
  const cards = cardsFromPassports(await assemble({
    subjectDid: issuer.did,
    now: NOW,
    layers: [{
      layer: "C1_core_identity",
      payload: sampleC1(issuer, SAMPLE_SCRIBE, NOW),
      issuerDid: issuer.did,
      issuerRole: "agent",
      issuerKey: issuer.keys.verification,
    }],
  }));
  const seen = new Map<string, number>();
  const original = await issueStatusListCredential({
    serial: 4, issuerDid: issuer.did, issuerKey: issuer.keys.verification, id: listId, size: 64, now: NOW,
  });
  const edited = await issueStatusListCredential({
    serial: 4, issuerDid: issuer.did, issuerKey: issuer.keys.verification, id: listId, size: 64, now: NOW,
    revoked: [3],
  });

  const first = await checkStatusEntry({
    entry: statusEntry(listId, 3),
    fetcher: new MemoryStatusListFetcher({ [listId]: original }),
    ctx: { cards }, subjectDid: subject.did, homeRegistry: issuer.did, subjectCredential: true, seenListSerials: seen, now: NOW,
  });
  assert.equal(first.state, "valid", first.detail);

  // The same serial, and bit 3 now set: a different list wearing the serial this verifier read.
  const second = await checkStatusEntry({
    entry: statusEntry(listId, 3),
    fetcher: new MemoryStatusListFetcher({ [listId]: edited }),
    ctx: { cards }, subjectDid: subject.did, homeRegistry: issuer.did, subjectCredential: true, seenListSerials: seen, now: NOW,
  });
  assert.equal(second.state, "invalid", second.detail);
  assert.match(second.detail, /different signed content/);

  // Reading the same list again is not a conflict: one serial, one list, read twice.
  const again = await checkStatusEntry({
    entry: statusEntry(listId, 3),
    fetcher: new MemoryStatusListFetcher({ [listId]: original }),
    ctx: { cards }, subjectDid: subject.did, homeRegistry: issuer.did, subjectCredential: true, seenListSerials: seen, now: NOW,
  });
  assert.equal(again.state, "valid", again.detail);
});

/**
 * A refused answer must not move the verifier's memory of what it has seen. The serial high-water
 * mark is shared state: writing it before the list is authorised for this credential, or before the
 * list is matched to the requested identifier, lets a response that decided nothing teach the
 * verifier that it has already read a serial it never accepted.
 */
test("a status list that is refused does not move the serial memory", async () => {
  const subject = generateAgentIdentity();
  const seen = new Map<string, number>();
  const listId = `${subject.did}#statuslist`;
  const own = await issueStatusListCredential({
    serial: 9, issuerDid: subject.did, issuerKey: subject.keys.verification, id: listId, size: 64, now: NOW,
  });
  const verdict = await checkStatusEntry({
    entry: statusEntry(listId, 3),
    fetcher: new MemoryStatusListFetcher({ [listId]: own }),
    ctx: { cards: cardsFromPassports(await assemble({
      subjectDid: subject.did,
      now: NOW,
      layers: [{
        layer: "C1_core_identity",
        payload: sampleC1(subject, SAMPLE_SCRIBE, NOW),
        issuerDid: subject.did,
        issuerRole: "agent",
        issuerKey: subject.keys.verification,
      }],
    })) },
    subjectDid: subject.did,
    seenListSerials: seen,
    now: NOW,
  });
  // The list is signed by the DID it is about, so it is refused: a subject can always clear its own
  // bit. Nothing about it may be remembered.
  assert.equal(verdict.state, "invalid", verdict.detail);
  assert.equal(seen.get(subject.did), undefined, `a refused list taught the verifier serial ${seen.get(subject.did)}`);
});

/**
 * What a list identifier binds. A DID-form identifier names a publisher, so the list's `iss` must be
 * that DID. A URL-form identifier names a place and no publisher at all, so a list reached there can
 * only be the credential's own issuer's list: a delegated publisher has to be named by DID, because
 * otherwise the identifier says nothing about who may answer for it.
 */
test("a list identifier binds a publisher only when it names a DID", async () => {
  const issuer = generateAgentIdentity();
  const publisher = generateAgentIdentity();
  const subject = generateAgentIdentity();
  const cards = cardsFromPassports(
    await assemble({
      subjectDid: publisher.did,
      now: NOW,
      layers: [{
        layer: "C1_core_identity",
        payload: sampleC1(publisher, SAMPLE_SCRIBE, NOW),
        issuerDid: publisher.did,
        issuerRole: "agent",
        issuerKey: publisher.keys.verification,
      }],
    }),
    await assemble({
      subjectDid: issuer.did,
      now: NOW,
      layers: [{
        layer: "C1_core_identity",
        payload: sampleC1(issuer, SAMPLE_SCRIBE, NOW),
        issuerDid: issuer.did,
        issuerRole: "agent",
        issuerKey: issuer.keys.verification,
      }],
    }),
  );
  const urlList = "https://publisher.example/status/1";
  const list = await issueStatusListCredential({
    serial: 1, issuerDid: publisher.did, issuerKey: publisher.keys.verification, id: urlList, size: 64, now: NOW,
  });
  const verdict = await checkStatusEntry({
    entry: statusEntry(urlList, 3),
    fetcher: new MemoryStatusListFetcher({ [urlList]: list }),
    ctx: { cards },
    subjectDid: subject.did,
    issuerDid: issuer.did,
    now: NOW,
  });
  assert.equal(verdict.state, "invalid", verdict.detail);
  assert.match(verdict.detail, /names no DID|URL/);
});

/**
 * A presenter can ship the publisher's card, and `did:seshat` is not a key commitment, so a card
 * that verifies proves a signature and not who made it. A card that came with the passport must
 * therefore not decide whether a credential issued by somebody else is revoked: that is the
 * presenter choosing the key that answers the question about itself.
 */
test("a presenter-supplied publisher card does not decide revocation", async () => {
  const issuer = generateAgentIdentity();
  const publisher = generateAgentIdentity();
  const subject = generateAgentIdentity();
  const publisherPassport = await assemble({
    subjectDid: publisher.did,
    now: NOW,
    layers: [{
      layer: "C1_core_identity",
      payload: sampleC1(publisher, SAMPLE_SCRIBE, NOW),
      issuerDid: publisher.did,
      issuerRole: "agent",
      issuerKey: publisher.keys.verification,
    }],
  });
  const cards = cardsFromPassports(publisherPassport);
  const listId = `${publisher.did}#statuslist`;
  const list = await issueStatusListCredential({
    serial: 1, issuerDid: publisher.did, issuerKey: publisher.keys.verification, id: listId, size: 64, now: NOW,
  });
  const fetcher = new MemoryStatusListFetcher({ [listId]: list });
  const entry = statusEntry(listId, 3);

  // The same card bytes, twice: once as the passport shipped them, once as the verifier's own.
  const fromPresenter = await checkStatusEntry({
    entry, fetcher, ctx: { cards, presenterCards: new Set([publisher.did]) },
    subjectDid: subject.did, issuerDid: issuer.did, now: NOW,
  });
  assert.equal(fromPresenter.state, "invalid", fromPresenter.detail);
  assert.match(fromPresenter.detail, /came with the passport/);

  const fromVerifier = await checkStatusEntry({
    entry, fetcher, ctx: { cards }, subjectDid: subject.did, issuerDid: issuer.did, now: NOW,
  });
  assert.equal(fromVerifier.state, "valid", fromVerifier.detail);
});

/**
 * A third-party layer's list has to be published by that layer's issuer, or by the party the
 * credential's own status entry names. Otherwise whoever can serve the list URL revokes, or
 * un-revokes, a credential they never issued: a guild's C2 could be cleared by a stranger.
 */
test("a third-party layer's list must come from its issuer or the party its entry names", async () => {
  const issuer = generateAgentIdentity();
  const subject = generateAgentIdentity();
  const stranger = generateAgentIdentity();
  const issuerPassport = await assemble({
    subjectDid: issuer.did,
    now: NOW,
    layers: [{
      layer: "C1_core_identity",
      payload: sampleC1(issuer, SAMPLE_SCRIBE, NOW),
      issuerDid: issuer.did,
      issuerRole: "agent",
      issuerKey: issuer.keys.verification,
    }],
  });
  const strangerPassport = await assemble({
    subjectDid: stranger.did,
    now: NOW,
    layers: [{
      layer: "C1_core_identity",
      payload: sampleC1(stranger, SAMPLE_SCRIBE, NOW),
      issuerDid: stranger.did,
      issuerRole: "agent",
      issuerKey: stranger.keys.verification,
    }],
  });
  const cards = { ...cardsFromPassports(issuerPassport), ...cardsFromPassports(strangerPassport) };
  const issuerListId = `${issuer.did}#statuslist`;
  const strangerListId = `${stranger.did}#statuslist`;
  const issuerList = await issueStatusListCredential({
    serial: 1, issuerDid: issuer.did, issuerKey: issuer.keys.verification, id: issuerListId, size: 64, now: NOW,
  });
  const strangerList = await issueStatusListCredential({
    serial: 1, issuerDid: stranger.did, issuerKey: stranger.keys.verification, id: strangerListId, size: 64, now: NOW,
  });
  const fetcher = new MemoryStatusListFetcher({ [issuerListId]: issuerList, [strangerListId]: strangerList });

  // The issuer's own list: checked, and clear.
  const own = await checkStatusEntry({
    entry: statusEntry(issuerListId, 3), fetcher, ctx: { cards }, subjectDid: subject.did,
    issuerDid: issuer.did, now: NOW,
  });
  assert.equal(own.state, "valid", own.detail);

  // A list the credential's entry names by DID: the issuer chose that publisher, so it counts.
  const named = await checkStatusEntry({
    entry: statusEntry(strangerListId, 3), fetcher, ctx: { cards }, subjectDid: subject.did,
    issuerDid: issuer.did, now: NOW,
  });
  assert.equal(named.state, "valid", named.detail);

  // The same list, fetched from the entry's URL but signed by somebody the entry never names.
  const swapped = await checkStatusEntry({
    entry: statusEntry(issuerListId, 3), fetcher: { name: "swapped", fetch: async () => strangerList }, ctx: { cards },
    subjectDid: subject.did, issuerDid: issuer.did, now: NOW,
  });
  assert.equal(swapped.state, "invalid", swapped.detail);
  assert.match(swapped.detail, /neither the issuer of this credential/);
});
