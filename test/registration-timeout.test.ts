// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A registration waits for a registry that is slow to answer it (R-063).
 *
 * A registry verifies a proof of unique possession on a first registration, which is seconds rather than milliseconds,
 * and the deployment's own proof failed once on a busy CI runner because the client gave up after five. These tests
 * hold both halves of the rule: a client that named no deadline waits long enough for a slow answer, and a client that
 * named one keeps its own number instead of having the registration's default forced on it.
 */

import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import { test } from "node:test";
import {
  assemblePassport,
  didDocumentForRegistration,
  generateAgentIdentity,
  PUP_EMPTY_ROOT,
  RegistryClient,
  REGISTRATION_TIMEOUT_MS,
  SAMPLE_SCRIBE,
  sampleC1,
  statusEntry,
} from "../src/index.js";

const NOW = new Date("2026-12-26T06:00:00.000Z");

/**
 * A registry that answers everything a registration needs and takes its time over the registration itself.
 *
 * `/pup/root` answers the empty register, `/pup/proof` answers 409 (this registry already holds the commitment, so the
 * client sends no proof), and `/register` answers 201 after `delayMs`.
 */
async function slowRegistry(delayMs: number): Promise<{ url: string; server: Server }> {
  const server = createServer((request, response) => {
    const url = new URL(request.url ?? "/", "http://127.0.0.1");
    const send = (status: number, body: unknown): void => {
      response.writeHead(status, { "content-type": "application/json" });
      response.end(JSON.stringify(body));
    };
    if (url.pathname === "/pup/root") {
      send(200, { root: PUP_EMPTY_ROOT, size: 0, leaf_version: 3 });
      return;
    }
    if (url.pathname === "/pup/proof") {
      send(409, { error: "the register holds this commitment, so there is no absence to prove" });
      return;
    }
    if (url.pathname === "/register") {
      // Read the body before answering, so the client's request has really been sent.
      request.resume();
      request.on("end", () => {
        setTimeout(() => send(201, { registered: true }), delayMs);
      });
      return;
    }
    send(404, { error: `no route ${url.pathname}` });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  const port = typeof address === "object" && address !== null ? address.port : 0;
  return { url: `http://127.0.0.1:${port}`, server };
}

async function registration(registryUrl: string, client: RegistryClient) {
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
        credentialStatus: statusEntry(`${registryUrl}/statuslist`, 0),
      },
    ],
  });
  const document = await didDocumentForRegistration(passport, identity, NOW);
  return await client.register({ passport, didDocument: document, identity, now: NOW });
}

test("a client that named no deadline waits for a registry that takes six seconds", async () => {
  // Six seconds is past the five-second default every other call uses, and well inside the registration's own. If the
  // registration stopped carrying its default, this would fail with "did not answer within 5000ms".
  assert.ok(REGISTRATION_TIMEOUT_MS > 5_000, `a registration waits ${REGISTRATION_TIMEOUT_MS}ms, which is not longer than the default`);
  const registry = await slowRegistry(6_000);
  try {
    const answer = await registration(registry.url, new RegistryClient(registry.url));
    assert.equal(answer.status, 201, JSON.stringify(answer.body));
  } finally {
    await new Promise<void>((resolve) => registry.server.close(() => resolve()));
  }
});

test("a client that named its own deadline keeps it", async () => {
  // The registration's default is a default, not an override: a caller that asked for one second gets one second.
  const registry = await slowRegistry(3_000);
  try {
    const answer = await registration(registry.url, new RegistryClient(registry.url, { timeoutMs: 500 })).then(
      () => "answered",
      (error: Error) => error.message,
    );
    assert.match(String(answer), /did not answer within 500ms/, `the client's own deadline was overridden: ${answer}`);
  } finally {
    await new Promise<void>((resolve) => registry.server.close(() => resolve()));
  }
});
