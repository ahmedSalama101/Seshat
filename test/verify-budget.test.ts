// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The verification budget is work in progress, not arrivals (SECURITY: F8).
 *
 * `/verify` is the expensive route, and the rate limit counts requests, so one caller could keep as many verifications
 * in flight as it had sockets. The registry now takes a slot when it starts a verification and gives it back when the
 * request finishes, refusing past the limit with a 503. Two things have to hold for that to be a budget rather than a
 * suggestion: the check and the take happen with no await between them, or eight concurrent requests all pass the
 * check before any of them has taken a slot; and the comparison is `>=` the limit, not `>` it.
 *
 * The test holds eight slots the way a slow caller does - a `/verify` whose body never finishes arriving, which the
 * route waits on after it has taken its slot - and then asks whether the ninth is refused. Nothing here waits on a
 * clock: the held sockets are counted by reading the registry's own counter, and the same counter is what the release
 * is checked against.
 */

import assert from "node:assert/strict";
import { once } from "node:events";
import { mkdtempSync, rmSync } from "node:fs";
import { connect } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { assemblePassport, generateAgentIdentity, SAMPLE_SCRIBE, sampleC1, type PassportEnvelope } from "../src/index.js";
import { fetchForTest as fetch, startRegistryForTest as startRegistryServer } from "./fixtures/io.js";

const NOW = new Date("2026-12-30T12:00:00.000Z");
const METRICS_TOKEN = "test-metrics-token";
/** The limit the registry is built with. Stated here so the test fails if the number moves without this file. */
const LIMIT = 8;

/** A passport the route will accept as shaped like a passport, so the ninth request gets past the cheap refusals. */
async function shapedPassport(home: string): Promise<PassportEnvelope> {
  const subject = generateAgentIdentity();
  return await assemblePassport({
    subjectDid: subject.did,
    homeRegistry: home,
    layers: [
      {
        layer: "C1_core_identity",
        payload: sampleC1(subject, SAMPLE_SCRIBE, NOW),
        issuerDid: subject.did,
        issuerRole: "agent",
        issuerKey: subject.keys.verification,
      },
    ],
    now: NOW,
  });
}

/** The counter the route gates on, read from `/metrics` rather than guessed from timing. */
async function verificationsInFlight(base: string): Promise<number> {
  // Prometheus text, which is the form the counter is printed in for an operator; the JSON body is the other one.
  const response = await fetch(`${base}/metrics`, {
    headers: { authorization: `Bearer ${METRICS_TOKEN}`, accept: "text/plain" },
  });
  const text = await response.text();
  const match = /^seshat_verifications_in_flight (\d+)$/m.exec(text);
  assert.ok(match !== null, `the registry has to report the counter it gates on: ${text.slice(0, 300)}`);
  return Number(match[1]);
}

/** Wait until the counter reads `want`, or fail naming what it read instead. */
async function waitForCount(base: string, want: number, timeoutMs = 5000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  let seen = -1;
  while (Date.now() < deadline) {
    seen = await verificationsInFlight(base);
    if (seen === want) return;
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
  assert.equal(seen, want, `the registry's verification counter settled at ${seen}, not ${want}`);
}

test("the ninth verification is refused while eight are in flight, and the slot comes back", async () => {
  const dir = mkdtempSync(join(tmpdir(), "seshat-budget-"));
  const registry = await startRegistryServer({ dir, port: 0, now: () => NOW, rateLimit: false, metricsToken: METRICS_TOKEN });
  const port = Number(new URL(registry.url).port);
  const held: ReturnType<typeof connect>[] = [];
  try {
    const passport = await shapedPassport(registry.registryDid);
    const body = JSON.stringify({ passport });

    // Eight callers that announce a body and never finish sending it. The route takes its slot before it reads the
    // body, so each of these holds one for as long as the socket stays open - the shape of a slow client, and a
    // deterministic way to fill the budget without waiting on anything.
    for (let index = 0; index < LIMIT; index += 1) {
      const socket = connect(port, "127.0.0.1");
      await once(socket, "connect");
      socket.write(
        `POST /verify HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nContent-Type: application/json\r\n` +
          `Content-Length: ${body.length + 100}\r\n\r\n${body.slice(0, 10)}`,
      );
      held.push(socket);
    }
    await waitForCount(registry.url, LIMIT);

    // The ninth: a complete, well-formed request, refused because the budget is spent rather than because it is bad.
    const refused = await fetch(`${registry.url}/verify`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body,
    });
    assert.equal(refused.status, 503, `the ninth verification has to be refused: ${await refused.clone().text()}`);
    const refusal = (await refused.json()) as { error?: string; retry_after_seconds?: number };
    assert.match(String(refusal.error), new RegExp(`${LIMIT}.*limit`), `the refusal has to name the limit: ${JSON.stringify(refusal)}`);
    assert.equal(refusal.retry_after_seconds, 1);
    // Refused, not counted: a refusal that also took a slot would leak one per rejected request.
    assert.equal(await verificationsInFlight(registry.url), LIMIT, "a refused verification must not hold a slot");

    // End the eight. A request whose socket dies still finishes, so the slots come back without a verdict being sent.
    for (const socket of held.splice(0)) socket.destroy();
    await waitForCount(registry.url, 0);

    // And the budget is usable again: the same request that was refused a moment ago now runs.
    const after = await fetch(`${registry.url}/verify`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body,
    });
    assert.notEqual(after.status, 503, "the slot has to come back when the work that held it ends");
    assert.equal(after.status, 200, await after.clone().text());
  } finally {
    for (const socket of held) socket.destroy();
    await registry.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
