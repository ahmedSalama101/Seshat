// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A shutdown has to end the connections it accepted, not wait for them.
 *
 * `server.close()` waits for every connection to finish and `closeIdleConnections()` only reaches the
 * ones between requests. A client that sends headers and then stalls is neither, so before this fix the
 * close callback never fired and the fixture that closes a registry hung - which is how four test files
 * across three node versions went silent for two minutes with no test named.
 */

import assert from "node:assert/strict";
import { connect } from "node:net";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { startRegistryForTest } from "./fixtures/io.js";

/** Fail with a sentence rather than letting the runner time out with no name. */
function within<T>(promise: Promise<T>, ms: number, what: string): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(what)), ms);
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
}

async function withRegistry<T>(body: (registry: { url: string; close: (options?: { timeoutMs?: number }) => Promise<void> }) => Promise<T>): Promise<T> {
  const dir = mkdtempSync(join(tmpdir(), "seshat-close-"));
  const registry = await startRegistryForTest({ dir, port: 0, now: () => new Date("2026-12-14T10:00:00.000Z") });
  try {
    return await body(registry);
  } finally {
    // Bounded here too: this finally is the same shape as the fixture that went silent, so a hang
    // in the close has to fail with a sentence rather than leave the file with no name.
    await within(registry.close({ timeoutMs: 10_000 }), 12_000, "the registry close never completed");
    rmSync(dir, { recursive: true, force: true });
  }
}

test("an idle keep-alive connection does not hold the close open", async () => {
  await withRegistry(async (registry) => {
    const port = Number(new URL(registry.url).port);
    const socket = connect(port, "127.0.0.1");
    await new Promise<void>((resolve, reject) => {
      socket.once("connect", () => resolve());
      socket.once("error", reject);
    });
    // One complete request, connection kept alive: idle, so closeIdleConnections reaches it.
    socket.write("GET /ready HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n");
    await new Promise((resolve) => setTimeout(resolve, 100));
    socket.destroy();
  });
});

test("a connection that stalled mid-request does not hold the close open", async () => {
  await withRegistry(async (registry) => {
    const port = Number(new URL(registry.url).port);
    const socket = connect(port, "127.0.0.1");
    await new Promise<void>((resolve, reject) => {
      socket.once("connect", () => resolve());
      socket.once("error", reject);
    });
    let closed = false;
    socket.once("close", () => {
      closed = true;
    });
    // Headers promise a body that never arrives: the connection is active, not idle, so only
    // destroying it lets the close callback fire.
    socket.write("POST /verify HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 4096\r\n\r\n{");

    await within(registry.close({ timeoutMs: 5_000 }), 8_000, "the registry close did not complete with a stalled connection open");
    await new Promise((resolve) => setTimeout(resolve, 100));
    assert.equal(closed, true, "the stalled connection was ended by the shutdown");
  });
});
