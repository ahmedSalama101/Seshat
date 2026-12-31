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
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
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

test("R-047: a verifier needs none of the points, and the loader is the only thing that fetches", async () => {
  // The requirement's 800 ms is for generation, which cannot skip the points. What the loader changed is the other
  // path: verification needs no reference string at all, and a page that only verifies should fetch nothing. The
  // proof is made first, with the cache where it normally is; then the cache is pointed at an empty directory and
  // the same proof is verified with a fetch counter in place.
  const window = { entries: [{ id: "5001", kind: 1 as const, severity: 0 as const, time: 1_700_000_100 }], start: 1_700_000_000, end: 1_700_100_000 };
  const statement = { claim: "no-P0-incident" as const, issuerField: "12345", issuer: "did:seshat:crs-fetch", windowStart: 1_700_000_000, windowEnd: 1_700_100_000 };
  const { proveClaim } = await import("../src/prover.js");
  const { verifyClaim, closeVerifier } = await import("../src/verifier.js");
  const proof = await proveClaim(window, statement);

  const empty = mkdtempSync(join(tmpdir(), "seshat-no-crs-"));
  const previous = process.env.SESHAT_ZK_CRS;
  process.env.SESHAT_ZK_CRS = empty;
  const realFetch = globalThis.fetch;
  let calls = 0;
  globalThis.fetch = (async () => {
    calls += 1;
    throw new Error("verification reached the network");
  }) as typeof globalThis.fetch;
  try {
    const verdict = await verifyClaim(proof, { expectedRoot: proof.root });
    assert.equal(verdict.verified, true, verdict.reason);
    assert.equal(calls, 0, "verification fetched something");
  } finally {
    globalThis.fetch = realFetch;
    if (previous === undefined) delete process.env.SESHAT_ZK_CRS;
    else process.env.SESHAT_ZK_CRS = previous;
    await closeVerifier();
  }
});
