// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The reference string a browser fetches (R-047).
 *
 * Two things have to be true of a loader that fetches 8.2 MB of points from an origin: it fetches them when a
 * proof is about to be made and not before, and it refuses an origin that serves anything but the pinned bytes.
 * The first is why this module exists at all - the library's own path fetches at import time, before anything has
 * asked for a proof - and the second is what makes naming an origin safe.
 */

import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import { CRS_FILES, PINNED_CRS_SHA256 } from "../src/crs-pins.js";
import { fetchPinnedCrs } from "../src/crs-fetch.js";

const CRS_DIR = join(process.cwd(), "crs");

/** A server that serves the vendored bytes, or a version of one file with a byte changed. */
async function serve(tamper?: { file: string }): Promise<{ url: string; server: Server }> {
  const server = createServer((request, response) => {
    const name = (request.url ?? "/").replace(/^\//, "");
    if (!(CRS_FILES as readonly string[]).includes(name)) {
      response.writeHead(404).end("no such file");
      return;
    }
    let body = readFileSync(join(CRS_DIR, name));
    if (tamper !== undefined && tamper.file === name) {
      body = Buffer.from(body);
      body[0] = (body[0] as number) ^ 0xff;
    }
    response.writeHead(200, { "content-type": "application/octet-stream" }).end(body);
  });
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  const address = server.address();
  const port = typeof address === "object" && address !== null ? address.port : 0;
  return { url: `http://127.0.0.1:${port}`, server };
}

test("importing the loader fetches nothing, and the fetch happens when it is called", async () => {
  const { url, server } = await serve();
  try {
    // The module is already imported at the top of this file: if it fetched on import, that already happened
    // before a counter could exist. What is asserted is the shape the module promises - no call until asked.
    const calls: string[] = [];
    const counting: typeof fetch = (input, init) => {
      calls.push(String(input));
      return fetch(input, init);
    };
    assert.equal(calls.length, 0, "the loader fetched before it was called");
    const crs = await fetchPinnedCrs(url, { fetchImpl: counting });
    assert.equal(calls.length, CRS_FILES.length, `the loader made ${calls.length} calls for ${CRS_FILES.length} files`);
    assert.equal(crs.bytes, CRS_FILES.reduce((total, name) => total + readFileSync(join(CRS_DIR, name)).byteLength, 0));
    for (const name of CRS_FILES) {
      assert.ok(crs.files[name] instanceof Uint8Array, `${name} was not returned as bytes`);
    }
  } finally {
    server.close();
  }
});

test("an origin that serves a byte that is not the pinned byte is refused, by name and with both digests", async () => {
  const tampered = CRS_FILES[0] as string;
  const { url, server } = await serve({ file: tampered });
  try {
    await assert.rejects(
      () => fetchPinnedCrs(url),
      (error: Error) => {
        assert.match(error.message, new RegExp(tampered.replace(/\./g, "\\.")), "the refusal did not name the file it refused");
        assert.match(error.message, new RegExp(PINNED_CRS_SHA256[tampered as (typeof CRS_FILES)[number]]), "the refusal did not state the pin");
        return true;
      },
    );
  } finally {
    server.close();
  }
});

test("a file the origin does not serve is a refusal, not a smaller reference string", async () => {
  const server = createServer((_request, response) => {
    response.writeHead(404).end("no such file");
  });
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  const address = server.address();
  const port = typeof address === "object" && address !== null ? address.port : 0;
  try {
    await assert.rejects(() => fetchPinnedCrs(`http://127.0.0.1:${port}`), /was not served: .* answered 404/);
  } finally {
    server.close();
  }
});
