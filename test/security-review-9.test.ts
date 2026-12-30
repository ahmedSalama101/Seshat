// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The ninth review pass: concurrency and the unauthenticated routes.
 *
 * The tests here are the ones that have to fail on the build before the fix, and they are written
 * to fail *reliably* rather than when the scheduler happens to cooperate: a race is driven with
 * concurrent requests in a loop, and the assertion is the property, not one interleaving of it.
 */

import { fetchForTest as fetch, startRegistryForTest as startRegistryServer } from "./fixtures/io.js";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  assemblePassport,
  decodeBitstring,
  decodeStatusListCredential,
  didDocumentForRegistration,
  didDocumentFromC1,
  generateAgentIdentity,
  monitorRegistries,
  registrationPossession,
  RegistryClient,
  SAMPLE_SCRIBE,
  sampleC1,
  statusEntry,
  type RunningRegistry,
} from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");

async function withRegistry<T>(
  body: (registry: RunningRegistry, clock: { set(at: Date): void }) => Promise<T>,
  options: {
    maxRegistrations?: number;
    statusListRefreshSeconds?: number;
    statusListCapacity?: number;
    reservationTtlSeconds?: number;
  } = {},
): Promise<T> {
  const dir = mkdtempSync(join(tmpdir(), "seshat-review9-"));
  let now = NOW;
  const registry = await startRegistryServer({
    // This test is about the release path and the list, and reserves with a bare DID.
    requireSignedReservations: false,

    dir,
    port: 0,
    now: () => now,
    // The point of these tests is the concurrency, not the per-client rate limit, and a burst of
    // eight readers twenty-five times over would hit it and answer 429.
    rateLimit: false,
    // The same reasoning for the proof gate: this test drives five hundred refusals through one DID on purpose, so
    // the per-DID bound is widened rather than being what the test measures.
    proofGate: { perKeyMax: 1_000 }, 
    ...(options.maxRegistrations !== undefined ? { maxRegistrations: options.maxRegistrations } : {}),
    ...(options.statusListRefreshSeconds !== undefined
      ? { statusListRefreshSeconds: options.statusListRefreshSeconds }
      : {}),
    ...(options.statusListCapacity !== undefined ? { statusListCapacity: options.statusListCapacity } : {}),
    ...(options.reservationTtlSeconds !== undefined ? { reservationTtlSeconds: options.reservationTtlSeconds } : {}),
  });
  try {
    return await body(registry, {
      set: (at: Date) => {
        now = at;
      },
    });
  } finally {
    await registry.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

/** The serial of the list this registry serves, and the credential itself. */
async function servedList(registry: RunningRegistry): Promise<{ serial: number; credential: string }> {
  const response = await fetch(`${registry.url}/statuslist`);
  const credential = await response.text();
  return { serial: Number(decodeStatusListCredential(credential).credentialSubject.serial), credential };
}

test("concurrent status-list requests never serve a serial that goes backwards", async () => {
  // Ninth pass, finding 3: the re-sign was not serialised and the cache kept whichever signing
  // finished last, so two concurrent requests took two serials and the lower one could land after
  // the higher one. A verifier holding the higher serial then refused the registry's own list as a
  // replay for the whole refresh window.
  await withRegistry(async (registry, clock) => {
    const seen: number[] = [];
    let round = 0;
    // The cache is served for the refresh window, so each round moves the clock past it: every round
    // therefore has to re-sign, and eight readers arrive at once while the cache is empty.
    const advance = (): void => {
      round += 1;
      clock.set(new Date(NOW.getTime() + round * 61_000));
    };
    assert.ok((await servedList(registry)).serial >= 1);
    for (let attempt = 0; attempt < 25; attempt += 1) {
      advance();
      const burst = await Promise.all(
        Array.from({ length: 8 }, async () => (await servedList(registry)).serial),
      );
      seen.push(...burst);
      for (let index = 1; index < seen.length; index += 1) {
        assert.ok(
          (seen[index] as number) >= (seen[index - 1] as number),
          `serial went backwards: ${seen.join(", ")} - a verifier that saw ${seen[index - 1]} refuses ${seen[index]} as a replay`,
        );
      }
      assert.equal(
        new Set(burst).size,
        1,
        `eight concurrent readers of the same list were served ${JSON.stringify(burst)}: one re-sign, one serial`,
      );
    }
  });
});

test("five hundred unauthorised registrations against one DID do not fill the log", async () => {
  // Ninth pass, finding 4: every refused re-registration appended a permanent contest entry, with no
  // dedupe, cap or expiry. The log is the only equivocation detection the system has, and a monitor
  // refuses a log past its own limit - so an unauthenticated caller could make the registry
  // unmonitorable with a loop.
  await withRegistry(async (registry) => {
    const victim = generateAgentIdentity();
    const attacker = generateAgentIdentity();
    const reserved = await new RegistryClient(registry.url).reserve(victim.did, { identity: victim, now: NOW });
    assert.equal(reserved.status, 200, JSON.stringify(reserved.body));
    const victimPassport = await assemblePassport({
      subjectDid: victim.did,
      now: NOW,
      homeRegistry: registry.registryDid,
      layers: [
        {
          layer: "C1_core_identity",
          payload: sampleC1(victim, SAMPLE_SCRIBE, NOW),
          issuerDid: victim.did,
          issuerRole: "agent",
          issuerKey: victim.keys.verification,
          credentialStatus: statusEntry(registry.listId, reserved.body.status_list_index as number),
        },
      ],
    });
    assert.equal(
      (await new RegistryClient(registry.url).register({
        passport: victimPassport,
        didDocument: await didDocumentForRegistration(victimPassport, victim, NOW),
        identity: victim,
      })).status,
      201,
    );

    // One attacker, five hundred claims, no key of the victim's.
    const forged = await assemblePassport({
      subjectDid: victim.did,
      now: NOW,
      homeRegistry: registry.registryDid,
      layers: [
        {
          layer: "C1_core_identity",
          payload: { ...sampleC1(attacker, SAMPLE_SCRIBE, NOW), did: victim.did },
          issuerDid: victim.did,
          issuerRole: "agent",
          issuerKey: attacker.keys.verification,
          credentialStatus: statusEntry(registry.listId, reserved.body.status_list_index as number),
        },
      ],
    });
    const document = await didDocumentFromC1({
      c1: { ...sampleC1(attacker, SAMPLE_SCRIBE, NOW), did: victim.did },
      assertionKey: attacker.keys.assertion,
      now: NOW,
      homeRegistry: registry.registryDid,
      passportHash: forged.passport_meta.passport_hash,
    });
    const possession = await registrationPossession({
      passport: forged,
      identity: { ...attacker, did: victim.did },
      didDocument: document,
      homeRegistry: registry.registryDid,
      now: NOW,
    });
    for (let attempt = 0; attempt < 500; attempt += 1) {
      const refused = await new RegistryClient(registry.url).register({
        passport: forged,
        didDocument: document,
        possession,
      });
      assert.equal(refused.status, 409, `attempt ${attempt}: ${JSON.stringify(refused.body)}`);
      assert.equal(refused.body.contested, true, "the record still reads contested");
    }

    const log = (await (await fetch(`${registry.url}/log?count=1000`)).json()) as {
      entries?: { entry?: { type?: string } }[];
    };
    const contests = (log.entries ?? []).filter((row) => row.entry?.type === "contest");
    assert.equal(contests.length, 1, `the log took ${contests.length} contest entries for one DID`);

    // `/metrics` requires the admin token now: counters are reconnaissance for whoever picks a target. (SECURITY: F3)
    const metrics = (await (await fetch(`${registry.url}/metrics`, {
      headers: { authorization: `Bearer ${registry.store.adminToken}` },
    })).json()) as {
      contests?: { recorded?: number; deduped?: number; suppressed?: number };
      store?: { log_entries?: number };
    };
    assert.equal(metrics.contests?.recorded, 1);
    assert.equal(metrics.contests?.deduped, 499, `the cap and the window are visible: ${JSON.stringify(metrics.contests)}`);
    assert.ok((metrics.store?.log_entries ?? 0) < 10, `the log holds ${metrics.store?.log_entries} entries`);

    // The monitor still works, which is the property the flood was aimed at.
    const monitored = await monitorRegistries({
      registries: [{ did: registry.registryDid, url: registry.url }],
      now: NOW,
    });
    assert.deepEqual(monitored.errors, [], `the monitor could not read the log: ${monitored.errors.join("; ")}`);
    assert.equal(monitored.checked.length, 1);
  });
});

test("a released reservation frees the live slot and never the index, and the list grows to carry it", async () => {
  // Ninth pass, finding 5: releasing a reservation on its TTL freed the reservation count but not
  // the index counter, so `--max-registrations` stopped bounding after one TTL period and the list
  // could not carry the indices that kept being handed out. Reusing a freed index is not the fix -
  // it would resurrect the credential that used it - so the list grows in blocks instead, and the
  // live bound stays a bound on live records.
  await withRegistry(
    async (registry, clock) => {
      const reserve = async (n: number) => {
        const did = `did:seshat:${n.toString(16).padStart(64, "0")}`;
        const response = await new RegistryClient(registry.url).reserve(did);
        return { status: response.status, index: response.body.status_list_index as number | undefined, body: response.body };
      };
      const listSize = async (): Promise<number> => {
        const text = await (await fetch(`${registry.url}/statuslist`)).text();
        const payload = decodeStatusListCredential(text);
        return decodeBitstring(payload.credentialSubject.encodedList).length * 8;
      };

      const first: number[] = [];
      for (let n = 0; n < 8; n += 1) {
        const reserved = await reserve(n);
        assert.equal(reserved.status, 200, JSON.stringify(reserved.body));
        first.push(reserved.index as number);
      }
      assert.deepEqual(first, [0, 1, 2, 3, 4, 5, 6, 7], "eight reservations take the first eight bits");
      assert.equal(await listSize(), 8, "a block of eight carries eight indices");

      // The live bound still bounds: eight live records is the limit.
      const overLimit = await reserve(99);
      assert.equal(overLimit.status, 507, JSON.stringify(overLimit.body));
      assert.match(String(overLimit.body.error), /which is its limit \(--max-registrations 8\)/);

      // Past the TTL the reservations are released, the live slot is free again - and the index
      // counter does not go back, so the next DID gets bit eight and the list has to grow.
      clock.set(new Date(NOW.getTime() + 901_000));
      const afterTtl = await reserve(8);
      assert.equal(afterTtl.status, 200, JSON.stringify(afterTtl.body));
      assert.equal(afterTtl.index, 8, "the released index is not reused: bit eight, not bit zero");
      assert.equal(await listSize(), 16, "and the list grew a block to carry it");

      const indexes = [...first, afterTtl.index as number];
      assert.equal(new Set(indexes).size, indexes.length, "no index is ever handed out twice");
      assert.ok(Math.max(...indexes) < (await listSize()), "every index handed out has a bit in the list");
    },
    { maxRegistrations: 8, statusListCapacity: 8, reservationTtlSeconds: 900 },
  );
});

test("a 413 does not wedge the connection it was refused on", async () => {
  // Ninth pass, finding 7: the 413 was written while the caller was still sending, and the socket
  // stayed open for keep-alive, so the rest of the oversized body was read as the next request. The
  // next request on that connection hung. A refusal has to end the connection it refused.
  const http = await import("node:http");
  await withRegistry(async (registry) => {
    const url = new URL(registry.url);
    const agent = new http.Agent({ keepAlive: true, maxSockets: 1 });
    const send = (body: string): Promise<{ status: number; connection: string }> =>
      new Promise((resolve, reject) => {
        const request = http.request(
          {
            host: url.hostname,
            port: url.port,
            path: "/verify",
            method: "POST",
            agent,
            headers: { "content-type": "application/json", "content-length": String(Buffer.byteLength(body)) },
          },
          (response) => {
            const connection = String(response.headers.connection ?? "");
            response.resume();
            response.on("end", () => resolve({ status: response.statusCode ?? 0, connection }));
          },
        );
        request.on("error", reject);
        request.end(body);
      });
    // Both requests are bounded in time, so the build before the fix fails with a sentence rather
    // than with a test that never settles.
    // A wedged connection never settles its own promise, so the timeout tears the socket down as
    // well as failing the test: otherwise the runner waits for a promise the event loop has left.
    const within = <T,>(promise: Promise<T>, what: string): Promise<T> =>
      new Promise<T>((resolve, reject) => {
        const timer = setTimeout(() => {
          agent.destroy();
          reject(new Error(what));
        }, 3000);
        promise.then(
          (value) => {
            clearTimeout(timer);
            resolve(value);
          },
          (error) => {
            clearTimeout(timer);
            reject(error);
          },
        );
      });
    try {
      const oversized = `{"passport":"${"x".repeat(3 * 1024 * 1024)}"}`;
      const refused = await within(send(oversized), "the oversized request never answered");
      assert.equal(refused.status, 413, "an oversized body is refused");
      // The mechanism, asserted directly: a refusal the caller is still sending into has to end the
      // connection, or the rest of the body is read as the next request on it.
      assert.equal(refused.connection, "close", "the 413 closes the connection it was refused on");
      // The same connection, if the pool kept it: this must answer, not hang.
      const after = await within(send("{}"), "the next request on the refused connection hung");
      assert.ok(after.status >= 400 && after.status < 500, `the next request answered ${after.status}`);
    } finally {
      agent.destroy();
    }
  });
});
