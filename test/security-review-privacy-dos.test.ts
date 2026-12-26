// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Security review 3 of Seshat v0.4: **privacy and resource exhaustion**.
 *
 * Written the way the first two reviews wrote theirs: each test **makes the attack succeed**, so
 * the suite stays green and every claim in `docs/SECURITY-REVIEW-PRIVACY-DOS.md` can be replayed
 * with `npm test`. The comment above each test states the behaviour that would be correct, i.e.
 * the assertion it becomes after a fix, so the file doubles as the regression suite for the fixes.
 *
 * Nothing in this file changes `src/`. Every key is a throwaway generated in-process, every
 * server is started on loopback by the test, and nothing outside the repository is contacted.
 */

import { fetchForTest as fetch, startRegistryForTest as startRegistryServer, listenForTest, closeServerForTest } from "./fixtures/io.js";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { mkdtempSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { gzipSync } from "node:zlib";
import { CompactSign } from "jose";
import { keyIdFor } from "../src/didseshat.js";
import { signingKey } from "../src/keys.js";
import {
  assemblePassport,
  attachAttestation,
  cardsFromPassports,
  clientCommitment,
  createWorkAgreement,
  decodeBitstring,
  didDocumentForRegistration,
  generateAgentIdentity,
  issueCompletionAttestation,
  issueLayerCredential,
  attestationCommitment,
  issueTierCredential,
  decodeTierCredential,
  newCommitmentNonce,
  TIER_COMMITMENT_VERSION,
  verifyTierCommitment,
  leafHash,
  merkleRoot,
  monitorRegistries,
  RegistryClient,
  registryEndpoint,
  sampleC1,
  SAMPLE_SCRIBE,
  signTreeHead,
  signWorkAgreement,
  statusEntry,
  verifyCommitment,
  verifyFederatedPassport,
  verifyPassport,
  verifyStatusListCredential,
  verifyTierCredential,
  type AgentIdentity,
  type PassportEnvelope,
  type RunningRegistry,
  type WorkAgreement,
  type WorkTerms,
} from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");
const DAY = 86400 * 1000;
const MIB = 1024 * 1024;

// ---------------------------------------------------------------------------
// Housekeeping
// ---------------------------------------------------------------------------

const dirs: string[] = [];
const servers: Server[] = [];
const registries: RunningRegistry[] = [];

test.after(async () => {
  for (const registry of registries) await registry.close();
  for (const server of servers) await closeServerForTest(server);
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true });
});

function scratch(): string {
  const dir = mkdtempSync(join(tmpdir(), "seshat-review3-"));
  dirs.push(dir);
  return dir;
}

async function registry(
  options: { maxRegistrations?: number; trust?: ReturnType<typeof registryEndpoint>[]; clock?: () => Date } = {},
): Promise<RunningRegistry> {
  const started = await startRegistryServer({
    // An unauthenticated squatter is the subject of this test, so the weaker path is the point.
    requireSignedReservations: false,

    dir: scratch(),
    port: 0,
    rateLimit: false,
    now: options.clock ?? (() => NOW),
    ...(options.maxRegistrations !== undefined ? { maxRegistrations: options.maxRegistrations } : {}),
    ...(options.trust ? { trust: options.trust } : {}),
  });
  registries.push(started);
  return started;
}

async function listen(handler: (request: IncomingMessage, response: ServerResponse) => void): Promise<{ url: string; server: Server }> {
  const server = createServer(handler);
  servers.push(server);
  await listenForTest(server);
  const address = server.address();
  const port = typeof address === "object" && address ? address.port : 0;
  return { url: `http://127.0.0.1:${port}`, server };
}

function rssMiB(): number {
  return process.memoryUsage().rss / MIB;
}

async function cardFor(identity: AgentIdentity): Promise<string> {
  return await issueLayerCredential({
    layer: "C1_core_identity",
    payload: sampleC1(identity, SAMPLE_SCRIBE, NOW),
    subjectDid: identity.did,
    issuerDid: identity.did,
    issuerRole: "agent",
    issuerKey: identity.keys.verification,
    now: NOW,
  });
}

/** A passport for `identity` with one self-issued C1 layer and, optionally, a status entry. */
async function passportFor(
  identity: AgentIdentity,
  status?: { listId: string; index: number },
  homeRegistry?: string,
): Promise<PassportEnvelope> {
  return await assemblePassport({
    subjectDid: identity.did,
    now: NOW,
    ...(homeRegistry ? { homeRegistry } : {}),
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(identity, SAMPLE_SCRIBE, NOW),
        issuerDid: identity.did,
        issuerRole: "agent",
        issuerKey: identity.keys.verification,
        ...(status ? { credentialStatus: statusEntry(status.listId, status.index) } : {}),
      },
    ],
  });
}

/** Register `identity` at `home` the ordinary way, so the registry holds a real record. */
async function registerAt(home: RunningRegistry, identity: AgentIdentity): Promise<PassportEnvelope> {
  const client = new RegistryClient(home.url);
  const reserved = await client.reserve(identity.did, { identity: identity, now: NOW });
  assert.equal(reserved.status, 200, JSON.stringify(reserved.body));
  const index = reserved.body.status_list_index as number;
  const passport = await passportFor(identity, { listId: home.listId, index }, home.registryDid);
  const document = await didDocumentForRegistration(passport, identity, NOW);
  const registered = await client.register({ passport, didDocument: document, identity });
  assert.equal(registered.status, 201, JSON.stringify(registered.body));
  return passport;
}

// ---------------------------------------------------------------------------
// A status list credential that is a GZIP bomb
// ---------------------------------------------------------------------------

/**
 * A compact-JWS-shaped status list credential whose `encodedList` is GZIP of `mib` MiB of zeros.
 *
 * With `issuer` the list is signed properly, so `verifyStatusListCredential` accepts it and the
 * decoded size can be read back from the verdict. Without one the signature is four bytes of
 * nonsense, which is enough for the second test below.
 */
function bombStatusListCredential(listId: string, mib: number): string {
  const encoded = gzipSync(Buffer.alloc(mib * MIB), { level: 9 }).toString("base64url");
  const issuer = `did:seshat:${"1".repeat(64)}`;
  const header = Buffer.from(JSON.stringify({ alg: "EdDSA", typ: "JWT", kid: `${issuer}#verification-1` })).toString("base64url");
  const payload = Buffer.from(
    JSON.stringify({
      iss: issuer,
      jti: listId,
      nbf: 1,
      iat: 1,
      exp: 4_000_000_000,
      seshat: { type: ["VerifiableCredential", "BitstringStatusListCredential"], context: [], statusPurpose: "revocation" },
      credentialSubject: { id: `${listId}#list`, type: "BitstringStatusList", statusPurpose: "revocation", encodedList: encoded, serial: 1 },
    }),
  ).toString("base64url");
  return `${header}.${payload}.AAAA`;
}

function statusListPayload(listId: string, issuerDid: string, encoded: string): string {
  return JSON.stringify({
    iss: issuerDid,
    jti: listId,
    nbf: Math.floor(NOW.getTime() / 1000),
    iat: Math.floor(NOW.getTime() / 1000),
    exp: 4_000_000_000,
    seshat: { type: ["VerifiableCredential", "BitstringStatusListCredential"], context: [], statusPurpose: "revocation" },
    credentialSubject: { id: `${listId}#list`, type: "BitstringStatusList", statusPurpose: "revocation", encodedList: encoded, serial: 1 },
  });
}

/** The same bomb, signed by a throwaway registry identity so the list verifies. */
async function signedBombStatusList(
  listId: string,
  mib: number,
  issuer: AgentIdentity,
): Promise<{ credential: string; card: string }> {
  const encoded = gzipSync(Buffer.alloc(mib * MIB), { level: 9 }).toString("base64url");
  const key = await signingKey(issuer.keys.verification);
  const credential = await new CompactSign(new TextEncoder().encode(statusListPayload(listId, issuer.did, encoded)))
    .setProtectedHeader({ alg: "EdDSA", typ: "JWT", kid: keyIdFor(issuer.did, issuer.keys.verification.keyId) })
    .sign(key);
  return { credential, card: await cardFor(issuer) };
}

test("a correctly signed status list that decodes to 256 MiB is refused", async () => {
  // Correct behaviour: `encodedList` is bounded before it is inflated (zlib's `maxOutputLength`,
  // and a ceiling on the decoded bitstring in `verifyStatusListCredential`), so an oversized list
  // is refused as malformed rather than decompressed. The assertions below then become
  // `assert.equal(verdict.valid, false)` and an error naming the size limit.
  const issuer = generateAgentIdentity();
  const listId = "http://127.0.0.1:1/statuslist";
  const { credential, card } = await signedBombStatusList(listId, 256, issuer);
  assert.ok(credential.length < 512 * 1024, `the whole credential is ${(credential.length / 1024).toFixed(0)} KiB, inside the 2 MB request-body limit`);

  const verdict = await verifyStatusListCredential({ credential, ctx: { cards: { [issuer.did]: card } }, now: NOW });

  // The signature is the issuer's and the purpose is right, and it is still refused: the ceiling
  // is on what the list decodes to, not on who signed it.
  assert.equal(verdict.valid, false);
  assert.equal(verdict.list, null, "nothing was handed back to read");
  assert.ok(
    verdict.errors.some((error) => /decodes to more than|refuses/.test(error)),
    `the refusal names the ceiling: ${verdict.errors.join("; ")}`,
  );
});

test("an unsigned status list is not inflated before its signature is looked at", async () => {
  // Correct behaviour: the signature is checked first, and the payload is not inflated until the
  // issuer's key has vouched for it. The assertion below then becomes `assert.ok(!errors.some(...))`.
  // Three bytes is not a multiple of 8, so the only way to see this error is to have decoded the
  // bitstring — from a credential with a four-byte "signature".
  const credential = (() => {
    const encoded = gzipSync(Buffer.from([1, 2, 3])).toString("base64url");
    const header = Buffer.from(JSON.stringify({ alg: "EdDSA", typ: "JWT", kid: `did:seshat:${"1".repeat(64)}#verification-1` })).toString("base64url");
    const payload = Buffer.from(statusListPayload("http://127.0.0.1:1/statuslist", `did:seshat:${"1".repeat(64)}`, encoded)).toString("base64url");
    return `${header}.${payload}.AAAA`;
  })();
  const verdict = await verifyStatusListCredential({ credential, ctx: { cards: {} }, now: NOW });
  assert.equal(verdict.valid, false);
  assert.ok(
    !verdict.errors.some((error) => error.includes("not a positive multiple of 8")),
    `it was decoded anyway: ${verdict.errors.join("; ")}`,
  );
  assert.ok(
    verdict.errors.some((error) => /not read: the list did not verify/.test(error)),
    `the verdict says the list was never inflated: ${verdict.errors.join("; ")}`,
  );
});

test("the bitstring decoder refuses anything above its ceiling", async () => {
  // Correct behaviour: `decodeBitstring` refuses anything above a documented ceiling (the
  // published list is 16 KiB; a few megabytes would be generous), and the ceiling is a parameter
  // of the function rather than a hope about the caller.
  const encoded = gzipSync(Buffer.alloc(64 * MIB), { level: 9 }).toString("base64url");
  assert.ok(encoded.length < 90 * 1024);
  assert.throws(() => decodeBitstring(encoded), /decodes to more than/);
  // And a list inside the ceiling still decodes, so the cap is a cap and not a ban.
  assert.equal(decodeBitstring(gzipSync(Buffer.alloc(16 * 1024)).toString("base64url")).length, 16 * 1024);
});

// ---------------------------------------------------------------------------
// Where a bomb comes from: a URL the passport chooses
// ---------------------------------------------------------------------------

test("a passport cannot make a federated verifier fetch a status list from an origin it never named", async () => {
  // Correct behaviour: `verifyFederatedPassport` builds its own `HttpStatusListFetcher` with
  // `allowOrigins` set to the origins its chain walk reached, exactly as the registry does, so a
  // URL the passport chose is never fetched. `hits` then stays 0.
  let hits = 0;
  const served = await listen((_request, response) => {
    hits += 1;
    response.writeHead(200, { "content-type": "application/vc+jwt" });
    response.end(bombStatusListCredential("http://127.0.0.1:1/statuslist", 8));
  });

  const worker = generateAgentIdentity();
  const passport = await passportFor(worker, { listId: `${served.url}/statuslist`, index: 0 });
  const anchor = registryEndpoint(`did:seshat:${"2".repeat(64)}`, served.url);

  const result = await verifyFederatedPassport(passport, { anchors: [anchor] });
  assert.equal(hits, 0, "the verifier did not fetch the URL the passport chose");
  assert.equal(result.valid, false, "and the passport is not valid");

  // A caller that seeds the allow-list cannot widen it: the chain walk still decides, and the
  // passport's origin is not on it.
  await verifyFederatedPassport(passport, { anchors: [anchor], statusListOrigins: new Set(["http://127.0.0.1:1"]) });
  assert.equal(hits, 0, "naming an origin the chain did not reach does not make it fetchable");
});

test("`seshat verify --registry` does not fetch the passport's status list from an origin it was not told to trust", async () => {
  // Correct behaviour: the CLI passes a `statusListOrigins` set (or the fetch fails closed), so a
  // passport a user was emailed cannot make their terminal fetch a URL of the sender's choosing.
  let hits = 0;
  const served = await listen((_request, response) => {
    hits += 1;
    response.writeHead(200, { "content-type": "application/vc+jwt" });
    response.end(bombStatusListCredential("http://127.0.0.1:1/statuslist", 8));
  });

  const worker = generateAgentIdentity();
  const passport = await passportFor(worker, { listId: `${served.url}/statuslist`, index: 0 });
  const file = join(scratch(), "passport.json");
  writeFileSync(file, JSON.stringify(passport, null, 2));

  const cli = join(process.cwd(), "dist", "src", "cli.js");
  const anchor = `did:seshat:${"2".repeat(64)}@${served.url}`;
  const exit = await new Promise<number>((resolve, reject) => {
    execFile(process.execPath, [cli, "verify", file, "--registry", anchor], { timeout: 30_000, killSignal: "SIGKILL" }, (error) => {
      if (error === null) resolve(0);
      else if (typeof error.code === "number") resolve(error.code);
      else reject(error);
    });
  });

  assert.equal(hits, 0, "the CLI did not fetch the URL the passport chose");
  assert.equal(exit, 1, "and refused the passport afterwards");
});

test("poc: the origin set the registry fills in bounds where a list comes from, not how big it may be", async () => {
  // Correct behaviour: the decoded bitstring is bounded, so a registry on the chain can be wrong
  // about its own list but cannot make this registry allocate an arbitrary buffer. An origin
  // allow-list is a defence against a URL the *passport* chose, not against the size of what a
  // vouched-for registry serves.
  let hits = 0;
  const issuer = generateAgentIdentity();
  const served = await listen((_request, response) => {
    hits += 1;
    response.writeHead(200, { "content-type": "application/vc+jwt" });
    void signedBombStatusList(`${served.url}/statuslist`, 8, issuer).then((signed) => response.end(signed.credential));
  });

  const worker = generateAgentIdentity();
  const passport = await passportFor(worker, { listId: `${served.url}/statuslist`, index: 0 });
  await verifyFederatedPassport(passport, {
    anchors: [registryEndpoint(`did:seshat:${"2".repeat(64)}`, served.url)],
    // Exactly what `verifyOnline` hands the fetcher: the origins its chain walk reached.
    statusListOrigins: new Set([served.url]),
  });
  assert.equal(hits, 1, "a chain-vouched origin is read, and the decoder then expands whatever it served");
});

// ---------------------------------------------------------------------------
// The log: every request rehashes the whole thing
// ---------------------------------------------------------------------------

test("the log answers in bounded work and bounded pages, whatever its size", async () => {
  // The registry's clock moves with the re-registrations, because a proof of possession is only
  // good for five minutes either side of it.
  let offsetSeconds = 0;
  const home = await registry({ clock: () => new Date(NOW.getTime() + offsetSeconds * 1000) });
  const identity = generateAgentIdentity();
  const passport = await registerAt(home, identity);

  /**
   * One request, with what it cost in work as well as in time.
   *
   * The work is the assertion: `leafHashes` is what the reader actually did, and it is the property
   * this test is about. The milliseconds are recorded and only checked against a generous ceiling,
   * because under the suite's parallel load a wall-clock figure measures the machine's scheduler -
   * which is what made this test go red on good builds.
   */
  async function timed(path: string): Promise<{ ms: number; bytes: number; body: string; leafHashes: number }> {
    // The first request pays for the connection; the second is what a keep-alive client sees.
    await fetch(`${home.url}${path}`).then((response) => response.text());
    const before = home.logWork.leafHashesComputed;
    const started = performance.now();
    const response = await fetch(`${home.url}${path}`);
    const body = await response.text();
    return { ms: performance.now() - started, bytes: body.length, body, leafHashes: home.logWork.leafHashesComputed - before };
  }

  const one = await timed("/log/head");

  // One DID, re-registering itself: each re-registration appends a log entry. Just past one page, because that is
  // what the paging assertions below need and every entry costs a registration through a store that rewrites its
  // file: at 300 this test sat at 42 seconds on a loaded runner, which is a setup cost being mistaken for a hang.
  const entries = 210;
  for (let i = 0; i < entries; i += 1) {
    offsetSeconds = i + 1;
    const document = await didDocumentForRegistration(passport, identity, new Date(NOW.getTime() + offsetSeconds * 1000));
    const registered = await new RegistryClient(home.url).register({ passport, didDocument: document, identity });
    assert.equal(registered.status, 201, JSON.stringify(registered.body));
  }

  // The head is now cached against the log length, so answering it costs the new entries only:
  // the per-entry slope that used to be 11µs is gone, and the response is the same 20 bytes.
  const many = await timed("/log/head");
  assert.ok(many.bytes < 1024, `/log/head stays small (${many.bytes} bytes)`);
  // The property: the head after N appends hashes the N new leaves, not all N+1, and a head with
  // nothing new hashes nothing at all. Before the cache this was N+1 per request, and the wall-clock
  // assertion below caught it only when the machine happened to be quiet.
  // Each append hashed its own leaf when it arrived, so the head over a 211-entry log hashes none:
  // the work a reader costs is nothing, not "the whole log again". Without the cache this was 301
  // per request, which is what the old wall-clock assertion was trying to see.
  assert.equal(many.leafHashes, 0, `answering the head over ${entries + 1} entries hashed ${many.leafHashes} leaves, and a cached reader hashes none`);
  const again = await timed("/log/head");
  assert.equal(again.leafHashes, 0, "a second head with nothing new hashes no leaves at all");
  // A ceiling, not a budget: this can only fail if the reader hangs, not because the machine is busy.
  assert.ok(many.ms < 2000, `/log/head took ${many.ms.toFixed(1)}ms at ${entries + 1} entries, which is a hang rather than a cost`);

  // The log itself is paged, so one small request cannot buy a 60 MiB answer.
  const first = await timed("/log");
  const page = JSON.parse(first.body) as { entries: { index: number }[]; more: boolean; from: number; tree_size: number };
  assert.equal(page.from, 0);
  assert.equal(page.entries.length, 200, "the default page is 200 entries");
  assert.equal(page.more, true);
  assert.ok(first.bytes < 400_000, `the first page is ${(first.bytes / 1024).toFixed(0)} KiB, not the whole log`);

  const slice = JSON.parse((await timed(`/log?from=200&count=100`)).body) as { entries: { index: number }[]; more: boolean };
  assert.equal(slice.entries.length, 11, "the last page is what is left");
  assert.equal(slice.entries[0]?.index, 200);
  assert.equal(slice.more, false);

  // And the monitor reads it a page at a time, refusing a log past its own limit by name instead
  // of holding it in memory.
  const small = await monitorRegistries({ registries: [{ did: home.registryDid, url: home.url }], maxLogEntries: 50 });
  assert.equal(small.checked.length, 0);
  assert.match(small.errors.join(" "), /more than 50 entries, which is this monitor's limit/);
  const whole = await monitorRegistries({ registries: [{ did: home.registryDid, url: home.url }] });
  assert.equal(whole.errors.length, 0, whole.errors.join("; "));
  assert.equal(whole.checked[0]?.treeSize, entries + 1);
});

// ---------------------------------------------------------------------------
// Reserving every status bit
// ---------------------------------------------------------------------------

test("a stranger cannot close the registry to new DIDs by reserving every status bit", async () => {
  // A reservation has to be open: the bit must exist before the passport that names it. It must not
  // be permanent, or 131 072 unauthenticated requests close a registry for good.
  let now = new Date(NOW.getTime());
  const home = await registry({ maxRegistrations: 32, clock: () => now });
  const client = new RegistryClient(home.url);

  for (let i = 0; i < 32; i += 1) {
    const did = `did:seshat:${i.toString(16).padStart(64, "0")}`;
    const reserved = await client.reserve(did);
    assert.equal(reserved.status, 200, JSON.stringify(reserved.body));
  }
  const refused = await client.reserve(`did:seshat:${"f".repeat(64)}`);
  assert.equal(refused.status, 507, "a full list says so, cleanly");

  // Within the reservation's life the list really is full, and a real DID cannot get a bit.
  const victim = generateAgentIdentity();
  assert.equal((await client.reserve(victim.did, { identity: victim, now: NOW })).status, 507);

  // Past it, the reservations nobody came back for are released, and the same DID gets a bit and
  // registers. Fifteen minutes is the default; the registry's clock is what moves.
  now = new Date(NOW.getTime() + 901 * 1000);
  const later = await client.reserve(victim.did, { identity: victim, now: NOW });
  assert.equal(later.status, 200, JSON.stringify(later.body));
  const index = (later.body as { status_list_index: number }).status_list_index;
  const passport = await passportFor(victim, { listId: home.listId, index }, home.registryDid);
  const document = await didDocumentForRegistration(passport, victim, now);
  const registered = await client.register({ passport, didDocument: document, identity: victim });
  assert.equal(registered.status, 201, JSON.stringify(registered.body));
});

test("an operator can release a reservation that never became a record", async () => {
  const home = await registry({ maxRegistrations: 4 });
  const client = new RegistryClient(home.url);
  const squatter = `did:seshat:${"a".repeat(64)}`;
  assert.equal((await client.reserve(squatter)).status, 200);

  // Without the admin token nothing is released.
  assert.equal((await client.releaseReservation(squatter, "not-the-token")).status, 401);
  const released = await client.releaseReservation(squatter, home.store.adminToken);
  assert.equal(released.status, 200, JSON.stringify(released.body));
  assert.equal((released.body as { released: boolean }).released, true);
  // And releasing it twice says so rather than pretending.
  assert.equal((await client.releaseReservation(squatter, home.store.adminToken)).status, 404);
  // A record is not a reservation: a registered DID cannot be released out of the list.
  const identity = generateAgentIdentity();
  const reserved = await client.reserve(identity.did, { identity: identity, now: NOW });
  const index = (reserved.body as { status_list_index: number }).status_list_index;
  const passport = await passportFor(identity, { listId: home.listId, index }, home.registryDid);
  const document = await didDocumentForRegistration(passport, identity, NOW);
  assert.equal((await client.register({ passport, didDocument: document, identity })).status, 201);
  assert.equal((await client.releaseReservation(identity.did, home.store.adminToken)).status, 404);
});

test("poc: every reservation rewrites the whole registry file, so filling the list is quadratic work", async () => {
  // Correct behaviour: a reservation is an append, not a rewrite of every record, so the bytes the
  // registry writes do not grow with the number of reservations already held. The amplification
  // asserted below then stays near 1.
  const dir = scratch();
  const home = await startRegistryServer({
    // An unauthenticated squatter is the subject of this test, so the weaker path is the point.
    requireSignedReservations: false,
 dir, port: 0, rateLimit: false, now: () => NOW });
  registries.push(home);
  const client = new RegistryClient(home.url);
  const file = join(dir, "registry.json");

  const reservations = 800;
  let bytesWritten = 0;
  for (let i = 0; i < reservations; i += 1) {
    const reserved = await client.reserve(`did:seshat:${i.toString(16).padStart(64, "0")}`);
    assert.equal(reserved.status, 200);
    bytesWritten += statSync(file).size;
  }
  const amplification = bytesWritten / reservations;
  assert.ok(
    amplification > 20 * 1024,
    `one ~20-byte reservation rewrites ${(amplification / 1024).toFixed(0)} KiB of registry state on average`,
  );
  assert.ok(bytesWritten > 20 * MIB, `${(bytesWritten / MIB).toFixed(0)} MiB written for ${reservations} reservations`);
  // At the published capacity of 131072 bits the same arithmetic is ~700 GiB of writes, and the
  // last reservation parses and rewrites an ~11 MiB file, synchronously, on the event loop.
});

// ---------------------------------------------------------------------------
// The monitor and the HTTP client
// ---------------------------------------------------------------------------

test("the monitor refuses a log response above its cap instead of buffering it", async () => {
  // Correct behaviour: `httpRequest` refuses a body above a documented cap, and the monitor caps
  // the number of entries it will read. The monitor then reports an error instead of the log.
  const registryIdentity = generateAgentIdentity();
  const card = await cardFor(registryIdentity);
  const entries = Array.from({ length: 40_000 }, (_, i) => ({
    type: "registration" as const,
    registry: registryIdentity.did,
    did: `did:seshat:${i.toString(16).padStart(64, "0")}`,
    at: NOW.toISOString(),
    kind: "agent" as const,
    home_registry: registryIdentity.did,
    passport_hash: "a".repeat(64),
    credentials_hash: "b".repeat(64),
    status_list_index: i,
  }));
  const leaves = entries.map((entry) => leafHash(entry));
  const root = merkleRoot(leaves);
  const head = await signTreeHead({ registryDid: registryIdentity.did, key: registryIdentity.keys.verification, treeSize: entries.length, root, now: NOW });
  const body = JSON.stringify({
    registry_did: registryIdentity.did,
    tree_size: entries.length,
    root,
    head,
    entries: entries.map((entry, index) => ({ index, entry, leaf: leaves[index] })),
  });
  const served = await listen((request, response) => {
    if (request.url === "/card") {
      response.writeHead(200, { "content-type": "application/json" });
      response.end(JSON.stringify({ did: registryIdentity.did, c1_credential: card }));
      return;
    }
    response.writeHead(200, { "content-type": "application/json" });
    response.end(body);
  });

  const before = rssMiB();
  // The subject is the cap, not the clock: a slow machine must not change the answer, so the
  // request timeout is raised out of the way.
  const result = await monitorRegistries({
    registries: [{ did: registryIdentity.did, url: served.url }],
    timeoutMs: 120_000,
  });
  const grew = rssMiB() - before;

  // A body over the cap is refused, and the refusal names the limit rather than arriving as a
  // parse error or a truncated read. This is review 1's cap doing its job on the monitor path.
  assert.equal(result.errors.length, 1, `the monitor refuses it: ${result.errors.join("; ")}`);
  assert.match(result.errors[0] ?? "", /response is larger than \d+ bytes/);
  assert.equal(result.checked.length, 0, "and it checked nothing, because it read nothing");
  assert.ok(body.length > 8 * MIB, `one response body of ${(body.length / MIB).toFixed(1)} MiB`);
  // No RSS assertion here: the fixture itself holds the nine megabytes it built, so growth would
  // measure the test rather than the monitor. "Checked nothing" is the statement that matters.
  void grew;
});

test("malformed input is a 4xx, and a deeply nested body does not report an internal TypeError", async () => {
  // Correct behaviour: every input produces a verdict or a 4xx. A body that parses but is not a
  // passport is a 400 with a sentence about the input, not a 500 with an exception's message.
  // (The long-header case is included because it is the one malformed input that is handled
  // cleanly, by Node rather than by this code.)
  const home = await registry();

  const longHeader = await new Promise<number>((resolve) => {
    const url = new URL(home.url);
    import("node:http").then(({ request }) => {
      const call = request(
        { host: url.hostname, port: url.port, path: "/health", headers: { "x-long": "a".repeat(20 * 1024), connection: "close" } },
        (response) => resolve(response.statusCode ?? 0),
      );
      call.on("error", () => resolve(-1));
      call.end();
    });
  });
  assert.equal(longHeader, 431, "a 20 KiB header is refused by Node, before any of this code runs");

  const deep = `{"passport":${'{"a":'.repeat(300_000)}1${"}".repeat(300_000)}}`;
  const response = await fetch(`${home.url}/verify`, { method: "POST", body: deep });
  const answer = (await response.json()) as { error?: string };
  assert.ok(response.status >= 400 && response.status < 500, `a client error, got ${response.status}`);
  assert.doesNotMatch(String(answer.error), /Cannot convert|TypeError|undefined/, "no internal exception text");
});

// ---------------------------------------------------------------------------
// Privacy: the tier credential
// ---------------------------------------------------------------------------

async function tierWorld(): Promise<{
  client: AgentIdentity;
  worker: AgentIdentity;
  authorityA: AgentIdentity;
  authorityB: AgentIdentity;
  cards: Record<string, string>;
}> {
  const client = generateAgentIdentity();
  const worker = generateAgentIdentity();
  const authorityA = generateAgentIdentity();
  const authorityB = generateAgentIdentity();
  const cards: Record<string, string> = {
    [authorityA.did]: await cardFor(authorityA),
    [authorityB.did]: await cardFor(authorityB),
    [worker.did]: await cardFor(worker),
    [client.did]: await cardFor(client),
  };
  return { client, worker, authorityA, authorityB, cards };
}

test("poc: two tier credentials for the same client and worker never share a commitment, so repeat clients cannot be counted", async () => {
  // Correct behaviour (SPEC §13.3): "Two attestations from the same client to the same worker
  // share a commitment, deliberately: that is how repeat clients are counted." Either the
  // nonce is derived per (client, worker) pair — a store the authority keeps, which the library
  // does not have — or §13.3 says the opposite. The assertion below becomes `equal`.
  const { client, worker, authorityA } = await tierWorld();
  const issue = async () =>
    await issueTierCredential({
      authorityDid: authorityA.did,
      authorityKey: authorityA.keys.verification,
      workerDid: worker.did,
      clientDid: client.did,
      tier: "gold",
      now: NOW,
    });
  const first = await issue();
  const second = await issue();
  assert.notEqual(first.commitment, second.commitment);
  assert.notEqual(first.nonce, second.nonce);
});

test("two authorities that see the same client and worker cannot be joined", async () => {
  const { client, worker, authorityA, authorityB } = await tierWorld();
  const nonce = newCommitmentNonce();
  const fromA = await issueTierCredential({
    authorityDid: authorityA.did,
    authorityKey: authorityA.keys.verification,
    workerDid: worker.did,
    clientDid: client.did,
    tier: "gold",
    nonce,
    now: NOW,
  });
  const fromB = await issueTierCredential({
    authorityDid: authorityB.did,
    authorityKey: authorityB.keys.verification,
    workerDid: worker.did,
    clientDid: client.did,
    tier: "platinum",
    nonce,
    now: NOW,
  });
  // The authority and the tier are part of the commitment now, so one authority's value says
  // nothing about the same client at another: the rule "never reuse a nonce across authorities"
  // is no longer what the privacy rests on.
  assert.notEqual(fromA.commitment, fromB.commitment, "two authorities produce two identifiers");
  assert.equal(decodeTierCredential(fromA.credential).seshat.commitment_version, TIER_COMMITMENT_VERSION);
  assert.equal(
    verifyTierCommitment({
      commitment: fromA.commitment,
      authorityDid: authorityA.did,
      tier: "gold",
      clientDid: client.did,
      workerDid: worker.did,
      nonce,
    }),
    true,
  );
  // And it does not check out against the other authority.
  assert.equal(
    verifyTierCommitment({
      commitment: fromA.commitment,
      authorityDid: authorityB.did,
      tier: "gold",
      clientDid: client.did,
      workerDid: worker.did,
      nonce,
    }),
    false,
  );
});

test("a weak commitment nonce is refused, so the commitment cannot be opened from a public DID list", async () => {
  const { worker, authorityA } = await tierWorld();
  const client = generateAgentIdentity();

  // The nonce an authority could plausibly choose: a counter, a date, a padded id. All of them
  // used to be accepted, and each one made the commitment a lookup over a public DID list.
  for (const weakNonce of ["2026-12-14T10:00Z", "0".repeat(16), `${"0".repeat(43)}`]) {
    await assert.rejects(
      () =>
        issueTierCredential({
          authorityDid: authorityA.did,
          authorityKey: authorityA.keys.verification,
          workerDid: worker.did,
          clientDid: client.did,
          tier: "gold",
          nonce: weakNonce,
          now: NOW,
        }),
      /32 random bytes, base64url/,
      `nonce ${JSON.stringify(weakNonce)} was accepted`,
    );
  }

  // With the nonce the scheme requires, a candidate list of public DIDs opens nothing.
  const nonce = newCommitmentNonce();
  const issued = await issueTierCredential({
    authorityDid: authorityA.did,
    authorityKey: authorityA.keys.verification,
    workerDid: worker.did,
    clientDid: client.did,
    tier: "gold",
    now: NOW,
  });
  const candidates = [...Array.from({ length: 20 }, () => generateAgentIdentity().did), client.did];
  const recovered = candidates.filter((did) => clientCommitment(did, worker.did, nonce) === issued.commitment);
  assert.deepEqual(recovered, [], "no candidate opens the commitment without the nonce the client holds");
});

test("poc: the worker is its own tier authority and the credential verifies as platinum", async () => {
  // Correct behaviour: `verifyTierCredential` takes the set of authorities the verifier accepts
  // (a registry, a named party), refuses a credential whose authority is its own subject, and the
  // CLI takes the authority's card from a source the caller named rather than from a passport the
  // presenter supplied. The assertion below becomes `assert.equal(verdict.valid, false)`.
  const { client, worker, cards } = await tierWorld();
  const selfIssued = await issueTierCredential({
    authorityDid: worker.did,
    authorityKey: worker.keys.verification,
    workerDid: worker.did,
    clientDid: client.did,
    tier: "platinum",
    now: NOW,
  });
  const verdict = await verifyTierCredential({ credential: selfIssued.credential, ctx: { cards }, now: NOW });
  assert.equal(verdict.valid, true);
  assert.equal(verdict.tier, "platinum");
  assert.equal(verdict.authority, verdict.subject, "the authority is the worker");
  assert.equal(verdict.checks.every((check) => check.status !== "fail"), true);
});

test("a tier credential does not carry a join key to an object that names the client", async () => {
  // Correct behaviour: a tier credential that exists to hide the client does not carry a join key
  // to an object that names it — either `attestation_id` is a commitment, or the credential says
  // in so many words that naming the attestation names the client, and §13.3 lists it as a limit.
  // The assertion below becomes `assert.equal(attestation.issuer, null)` (or `notEqual client.did`).
  const client = generateAgentIdentity();
  const worker = generateAgentIdentity();
  const authority = generateAgentIdentity();
  const clientPassport = await passportFor(client);
  const workerPassport = await passportFor(worker);

  const terms: WorkTerms = {
    client_did: client.did,
    worker_did: worker.did,
    task: { task_id: "task-2026-0042", title: "Review a lease", description: "Flag every clause that shifts repair liability." },
    acceptance_criteria: ["Every clause is quoted with its page number"],
    price: { amount: "1200.00", currency: "EUR" },
    deadline: new Date(NOW.getTime() + 7 * DAY).toISOString(),
    created_at: NOW.toISOString(),
  };
  let agreement: WorkAgreement = createWorkAgreement(terms);
  agreement = await signWorkAgreement({ agreement, did: worker.did, key: worker.keys.assertion });
  agreement = await signWorkAgreement({ agreement, did: client.did, key: client.keys.assertion });
  const attestation = await issueCompletionAttestation({
    agreement,
    clientDid: client.did,
    clientKey: client.keys.verification,
    now: new Date(NOW.getTime() + DAY),
  });
  const attestationId = (
    JSON.parse(Buffer.from(attestation.split(".")[1] as string, "base64url").toString("utf8")) as { jti: string }
  ).jti;
  const withAttestation = attachAttestation(workerPassport, attestation, { cards: cardsFromPassports(clientPassport) });

  const tier = await issueTierCredential({
    authorityDid: authority.did,
    authorityKey: authority.keys.verification,
    workerDid: worker.did,
    clientDid: client.did,
    tier: "gold",
    attestationId,
    now: NOW,
  });

  // What a verifier holds: the worker's public passport and the tier credential. The passport's
  // attestation does name the client - it is an attestation, its issuer is the client - so the
  // credential must not be a pointer to it. It is not: it carries a salted commitment.
  const verified = await verifyPassport(withAttestation, { now: new Date(NOW.getTime() + DAY) });
  const named = verified.work.attestations.filter((entry) => entry.credentialId === attestationId);
  assert.equal(named.length, 1);
  assert.equal(named[0]?.issuer, client.did, "the attestation itself names the client, as an attestation must");

  const payload = JSON.parse(Buffer.from(tier.credential.split(".")[1] as string, "base64url").toString("utf8")) as {
    seshat: { attestation_id?: string | null; attestation_commitment?: string; client_commitment: string };
  };
  assert.equal(payload.seshat.attestation_id ?? null, null, "no plain attestation id to join on");
  assert.equal(payload.seshat.attestation_commitment, attestationCommitment(attestationId, tier.nonce));
  assert.ok(!JSON.stringify(payload).includes(client.did), "the credential alone does not name the client");
  assert.ok(!JSON.stringify(payload).includes(attestationId), "and it does not name the attestation either");

  // The authority can still make the trade deliberately, and the credential then says so.
  const plain = await issueTierCredential({
    authorityDid: authority.did,
    authorityKey: authority.keys.verification,
    workerDid: worker.did,
    clientDid: client.did,
    tier: "gold",
    attestationId,
    publishAttestationId: true,
    now: NOW,
  });
  const plainPayload = JSON.parse(Buffer.from(plain.credential.split(".")[1] as string, "base64url").toString("utf8")) as {
    seshat: { attestation_id?: string | null };
  };
  assert.equal(plainPayload.seshat.attestation_id, attestationId);
});

test("poc: a tier credential about one worker verifies with no complaint when the caller forgets to bind the subject", async () => {
  // Correct behaviour: `expectedSubject` is required, because a credential that is not about the
  // worker you are looking at is not evidence about that worker. The assertion below becomes
  // `assert.equal(verdict.valid, false)`.
  const { client, worker, authorityA, cards } = await tierWorld();
  const other = generateAgentIdentity();
  const issued = await issueTierCredential({
    authorityDid: authorityA.did,
    authorityKey: authorityA.keys.verification,
    workerDid: other.did,
    clientDid: client.did,
    tier: "gold",
    now: NOW,
  });
  const verdict = await verifyTierCredential({ credential: issued.credential, ctx: { cards }, now: NOW });
  assert.equal(verdict.valid, true);
  assert.notEqual(verdict.subject, worker.did, "it is about somebody else entirely");
});
