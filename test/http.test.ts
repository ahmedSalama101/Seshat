// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The transport, where it does more than one request per call.
 *
 * `httpRequest` follows redirects inside a single call. A caller that reports what a verification
 * cost counted once per call, so two requests read as one; the count has to be taken per hop, and
 * this is the test that says so.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { httpRequest } from "../src/index.js";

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
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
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
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});
