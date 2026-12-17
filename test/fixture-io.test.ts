// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

import assert from "node:assert/strict";
import { once } from "node:events";
import { createServer } from "node:http";
import { connect, createServer as createTcpServer } from "node:net";
import test from "node:test";
import { closeServerForTest, fetchForTest, listenForTest, withinTestDeadline } from "./fixtures/io.js";

function listeningPort(server: ReturnType<typeof createTcpServer>): number {
  const address = server.address();
  assert.ok(address && typeof address === "object");
  return address.port;
}

test("test fetch deadlines include a stalled response body and preserve caller cancellation", async (t) => {
  const server = createServer((_request, response) => { response.writeHead(200); response.flushHeaders(); });
  await listenForTest(server);
  t.after(() => closeServerForTest(server));
  const url = `http://127.0.0.1:${listeningPort(server)}`;
  const abort = new AbortController();
  const response = await fetchForTest(url, { signal: abort.signal }, 2000);
  abort.abort();
  await assert.rejects(response.text(), { name: "AbortError" });
  await assert.rejects(withinTestDeadline("stalled-body watchdog", (async () => {
    const stalled = await fetchForTest(url, undefined, 150);
    return await stalled.text();
  })(), { timeoutMs: 1500 }), (error: unknown) => error instanceof Error && ["AbortError", "TimeoutError"].includes(error.name));
});

test("test server teardown closes an open TCP connection rather than waiting for a peer", async (t) => {
  const server = createTcpServer();
  await listenForTest(server);
  const accepted = once(server, "connection", { signal: AbortSignal.timeout(2000) });
  const client = connect(listeningPort(server), "127.0.0.1");
  const disconnected = once(client, "close", { signal: AbortSignal.timeout(2000) });
  t.after(() => { client.destroy(); server.close(); });
  await accepted;
  await withinTestDeadline("fixture teardown watchdog", closeServerForTest(server), { timeoutMs: 1500 });
  await disconnected;
});
