// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Serve the phone measurement page to a device on the same network.
 *
 *   node tools/phone-proof/serve.mjs [--port 8099]
 *
 * It prints the addresses to type into the phone's browser. The page needs two headers a static file server will not
 * send - `Cross-Origin-Opener-Policy: same-origin` and `Cross-Origin-Embedder-Policy: require-corp` - because the
 * proof system's wasm uses a shared memory buffer, and a browser only allows that in a cross-origin-isolated page.
 * That is why this is a server and not a file to open: `file://` is never isolated.
 *
 * What it serves, and nothing else: the page, the circuit artifact, the reference string from `zk/crs`, and the two
 * packages the page imports from `zk/node_modules`. It reads no user data and writes nothing.
 */

import { createReadStream, existsSync, statSync } from "node:fs";
import { createServer } from "node:http";
import { networkInterfaces } from "node:os";
import { extname, join, normalize, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const repo = resolve(fileURLToPath(new URL("../..", import.meta.url)));
const here = join(repo, "tools", "phone-proof");
const zk = join(repo, "zk");

const portFlag = process.argv.indexOf("--port");
const port = portFlag === -1 ? 8099 : Number(process.argv[portFlag + 1]);
if (!Number.isInteger(port) || port <= 0 || port > 65535) {
  process.stderr.write("--port needs a number between 1 and 65535\n");
  process.exit(2);
}

const TYPES = new Map([
  [".html", "text/html; charset=utf-8"],
  [".js", "text/javascript; charset=utf-8"],
  [".mjs", "text/javascript; charset=utf-8"],
  [".json", "application/json; charset=utf-8"],
  [".wasm", "application/wasm"],
  [".dat", "application/octet-stream"],
  [".flat", "application/octet-stream"],
  [".txt", "text/plain; charset=utf-8"],
]);

/** Where a URL path is read from. Only these prefixes exist; anything else is a 404, not a directory listing. */
function fileFor(pathname) {
  const clean = normalize(decodeURIComponent(pathname)).replace(/^(\.\.[/\\])+/, "");
  if (clean === "/" || clean === "/index.html") return join(here, "index.html");
  if (clean === "/page.js") return join(here, "page.js");
  if (clean.startsWith("/artifacts/")) return join(zk, "artifacts", clean.slice("/artifacts/".length));
  if (clean.startsWith("/crs/")) return join(zk, "crs", clean.slice("/crs/".length));
  if (clean.startsWith("/zk/")) return join(zk, clean.slice("/zk/".length));
  return null;
}

const server = createServer((request, response) => {
  const url = new URL(request.url ?? "/", `http://${request.headers.host ?? "localhost"}`);
  const file = fileFor(url.pathname);
  if (file === null || !existsSync(file) || !statSync(file).isFile()) {
    response.writeHead(404, { "content-type": "text/plain; charset=utf-8" });
    response.end(`not here: ${url.pathname}\n`);
    return;
  }
  const type = TYPES.get(extname(file)) ?? "application/octet-stream";
  response.writeHead(200, {
    "content-type": type,
    // The page is isolated so the proof system's wasm may use shared memory.
    "cross-origin-opener-policy": "same-origin",
    "cross-origin-embedder-policy": "require-corp",
    "cross-origin-resource-policy": "same-origin",
    "cache-control": "no-store",
  });
  createReadStream(file).pipe(response);
});

server.listen(port, "0.0.0.0", () => {
  const addresses = [];
  for (const entries of Object.values(networkInterfaces())) {
    for (const entry of entries ?? []) {
      if (entry.family === "IPv4" && !entry.internal) addresses.push(entry.address);
    }
  }
  process.stdout.write(`the page is at, from this machine:\n  http://127.0.0.1:${port}/\n`);
  if (addresses.length === 0) {
    process.stdout.write("no network address found: connect this machine and the phone to the same network\n");
  } else {
    process.stdout.write("and from the phone, on the same network:\n");
    for (const address of addresses) process.stdout.write(`  http://${address}:${port}/\n`);
  }
  process.stdout.write("\nnothing is uploaded: the page measures in the browser and prints the numbers on the screen\n");
});
