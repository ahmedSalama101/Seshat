// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Serve the measurement page exactly as a static host does, for a local check.
 *
 *   node scripts/prepare-phone-proof.mjs      # fills docs/phone-proof/vendor|crs|artifacts (not committed)
 *   node scripts/serve-phone-proof.mjs [--port 8099]
 *
 * It sends no `Cross-Origin-Opener-Policy` and no `Cross-Origin-Embedder-Policy` on purpose: a static host cannot
 * send them either, and the page has to work without them - `coi-serviceworker.js` adds them at the edge. Testing
 * against a server that sets them would test a server nobody will use.
 */

import { createReadStream, existsSync, statSync } from "node:fs";
import { createServer } from "node:http";
import { extname, join, normalize, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const repo = resolve(fileURLToPath(new URL("..", import.meta.url)));
const here = join(repo, "docs", "phone-proof");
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
]);

const server = createServer((request, response) => {
  const url = new URL(request.url ?? "/", `http://${request.headers.host ?? "localhost"}`);
  const path = normalize(decodeURIComponent(url.pathname)).replace(/^(\.\.[/\\])+/, "");
  const file = join(here, path === "/" ? "index.html" : path);
  if (!file.startsWith(here) || !existsSync(file) || !statSync(file).isFile()) {
    response.writeHead(404, { "content-type": "text/plain; charset=utf-8" });
    response.end(`not here: ${url.pathname}\n`);
    return;
  }
  response.writeHead(200, {
    "content-type": TYPES.get(extname(file)) ?? "application/octet-stream",
    "cache-control": "no-store",
  });
  createReadStream(file).pipe(response);
});

server.listen(port, "127.0.0.1", () => {
  process.stdout.write(`the page is at http://127.0.0.1:${port}/\n`);
});
