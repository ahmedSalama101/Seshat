// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The transport, where it does more than one request per call.
 *
 * `httpRequest` follows redirects inside a single call. A caller that reports what a verification
 * cost counted once per call, so two requests read as one; the count has to be taken per hop, and
 * this is the test that says so.
 */

import { listenForTest, closeServerForTest } from "./fixtures/io.js";
import assert from "node:assert/strict";
import test from "node:test";
import { defaultTimeoutMs, httpRequest } from "../src/index.js";

test("a redirect is counted as the second request it is", async () => {
  const http = await import("node:http");
  const seen: string[] = [];
  const server = http.createServer((request, response) => {
    seen.push(request.url ?? "");
    if (request.url === "/first") {
      response.writeHead(302, { location: "/second" });
      response.end();
      return;
    }
    response.writeHead(200, { "content-type": "application/json" });
    response.end("{}");
  });
  await listenForTest(server);
  try {
    const address = server.address();
    const port = typeof address === "object" && address !== null ? address.port : 0;
    let hops = 0;
    const response = await httpRequest(`http://127.0.0.1:${port}/first`, {
      onRequest: () => {
        hops += 1;
      },
    });
    assert.equal(response.status, 200);
    assert.deepEqual(seen, ["/first", "/second"], "the server was asked twice");
    assert.equal(hops, 2, "and the caller was told twice: one call, two requests");
  } finally {
    await closeServerForTest(server);
  }
});

test("credentialed requests refuse a changed origin before dispatching the redirected request", async (t) => {
  const { createServer } = await import("node:http");
  const destination = createServer((_request, response) => response.end());
  await listenForTest(destination);
  t.after(() => closeServerForTest(destination));
  const target = destination.address() as { port: number };
  const source = createServer((_request, response) => {
    response.writeHead(302, { location: `http://127.0.0.1:${target.port}/second` }).end();
  });
  await listenForTest(source);
  t.after(() => closeServerForTest(source));
  const origin = source.address() as { port: number };
  let hops = 0;
  await assert.rejects(httpRequest(`http://127.0.0.1:${origin.port}/first`, {
    headers: { Authorization: "Bearer fixture-not-a-credential" },
    onRequest() {
      if (++hops > 1) throw new Error("the client attempted to dispatch a second request");
    },
  }), /credentialed request cannot redirect to a different origin/);
  assert.equal(hops, 1);
});

test("credentialed HTTP is refused before dispatch unless the host is a literal loopback address", async () => {
  for (const host of ["localhost", "example.invalid", "127.1", "2130706433"]) {
    let dispatched = false;
    await assert.rejects(httpRequest(`http://${host}/`, {
      headers: { authorization: "Bearer fixture-not-a-credential" },
      onRequest() {
        dispatched = true;
        throw new Error("the client attempted to dispatch a request");
      },
    }), /credentialed requests require HTTPS except on literal loopback/);
    assert.equal(dispatched, false, host);
  }
});

test("credentialed same-origin redirects and unauthenticated cross-origin redirects still work", async (t) => {
  const { createServer } = await import("node:http");
  const received: string[] = [];
  const destination = createServer((request, response) => {
    received.push(request.url ?? "");
    response.end("public");
  });
  await listenForTest(destination);
  t.after(() => closeServerForTest(destination));
  const target = destination.address() as { port: number };
  const source = createServer((request, response) => {
    if (request.url === "/external") {
      response.writeHead(302, { location: `http://127.0.0.1:${target.port}/public` }).end();
    } else if (request.url === "/internal") {
      response.writeHead(302, { location: "/same" }).end();
    } else {
      response.end(request.headers.authorization === "Bearer fixture-not-a-credential" ? "authenticated" : "missing");
    }
  });
  await listenForTest(source);
  t.after(() => closeServerForTest(source));
  const origin = source.address() as { port: number };
  const base = `http://127.0.0.1:${origin.port}`;
  assert.equal((await httpRequest(`${base}/internal`, {
    headers: { Authorization: "Bearer fixture-not-a-credential" },
  })).body, "authenticated");
  assert.equal((await httpRequest(`${base}/external`)).body, "public");
  assert.deepEqual(received, ["/public"]);
});

test("the deadline a request names no value for comes from the environment, and five seconds when it says nothing", () => {
  const saved = process.env.SESHAT_HTTP_TIMEOUT_MS;
  try {
    delete process.env.SESHAT_HTTP_TIMEOUT_MS;
    assert.equal(defaultTimeoutMs(), 5_000, "the library default is a policy for a client reaching a registry");
    process.env.SESHAT_HTTP_TIMEOUT_MS = "30000";
    assert.equal(defaultTimeoutMs(), 30_000, "the environment stated a ceiling and the client did not use it");
    // A value that is not a number of milliseconds is not a ceiling: falling back beats reading it as zero, which
    // would fail every request before it was sent.
    process.env.SESHAT_HTTP_TIMEOUT_MS = "not-a-number";
    assert.equal(defaultTimeoutMs(), 5_000);
    process.env.SESHAT_HTTP_TIMEOUT_MS = "0";
    assert.equal(defaultTimeoutMs(), 5_000);
  } finally {
    if (saved === undefined) delete process.env.SESHAT_HTTP_TIMEOUT_MS;
    else process.env.SESHAT_HTTP_TIMEOUT_MS = saved;
  }
});
