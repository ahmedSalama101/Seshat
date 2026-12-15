// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The ninth review pass: concurrency and the unauthenticated routes.
 *
 * The tests here are the ones that have to fail on the build before the fix, and they are written
 * to fail *reliably* rather than when the scheduler happens to cooperate: a race is driven with
 * concurrent requests in a loop, and the assertion is the property, not one interleaving of it.
 */

import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  assemblePassport,
  decodeStatusListCredential,
  didDocumentForRegistration,
  didDocumentFromC1,
  generateAgentIdentity,
  monitorRegistries,
  registrationPossession,
  RegistryClient,
  SAMPLE_SCRIBE,
  sampleC1,
  startRegistryServer,
  statusEntry,
  type RunningRegistry,
} from "../src/index.js";

const NOW = new Date("2026-12-14T10:00:00.000Z");

async function withRegistry<T>(
  body: (registry: RunningRegistry, clock: { set(at: Date): void }) => Promise<T>,
  options: { maxRegistrations?: number; statusListRefreshSeconds?: number } = {},
): Promise<T> {
  const dir = mkdtempSync(join(tmpdir(), "oap-review9-"));
  let now = NOW;
  const registry = await startRegistryServer({
    dir,
    port: 0,
    now: () => now,
    // The point of these tests is the concurrency, not the per-client rate limit, and a burst of
    // eight readers twenty-five times over would hit it and answer 429.
    rateLimit: false,
    ...(options.maxRegistrations !== undefined ? { maxRegistrations: options.maxRegistrations } : {}),
    ...(options.statusListRefreshSeconds !== undefined
      ? { statusListRefreshSeconds: options.statusListRefreshSeconds }
      : {}),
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
    const reserved = await new RegistryClient(registry.url).reserve(victim.did);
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

    const metrics = (await (await fetch(`${registry.url}/metrics`)).json()) as {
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
