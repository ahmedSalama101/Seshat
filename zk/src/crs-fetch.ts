// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The reference string for a runtime with no filesystem: fetched when it is needed, and checked against the pins.
 *
 * A prover needs 8.2 MB of points; a verifier needs none of it. In Node the bytes are vendored and `checkCrs`
 * hashes them before proving. A browser has no vendored directory, and the library it calls fetches the points
 * from its own host at import time - before anything has asked for a proof. That is the cost R-047 measured:
 * 2,306 ms of the 4,481 ms between page load and a verified proof, spent on points a page that only verifies
 * never needs.
 *
 * This module is the other way round. Nothing happens when it is imported: `fetchPinnedCrs` is called at the
 * moment a proof is about to be made, fetches the three files from one origin the caller names, hashes each one,
 * and refuses a file whose bytes are not the pinned bytes. A source that serves different points is refused for
 * the file it served, by name and with both digests, rather than used to prove something else.
 *
 * What it does not do: it does not choose the origin. A caller that names one is saying where its bytes come
 * from, and the pins are what make that choice safe to get wrong - an origin that serves anything else is refused
 * here rather than trusted.
 */

import { CRS_FILES, PINNED_CRS_SHA256 } from "./crs-pins.js";

/** The three files, as bytes, after every one of them hashed to its pin. */
export interface PinnedCrs {
  baseUrl: string;
  files: Record<(typeof CRS_FILES)[number], Uint8Array>;
  bytes: number;
}

/** SHA-256 as hex, through WebCrypto, so this module imports nothing a browser cannot load. */
async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes as unknown as ArrayBuffer);
  return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

/**
 * Fetch the pinned reference string from one origin and refuse anything that is not it.
 *
 * `baseUrl` is joined with each file name and fetched with `no-store`, because a cached copy of the wrong bytes
 * is the same failure as a served one. `fetchImpl` exists so a test can count calls: the point of the module is
 * that none happen until this function is called.
 */
export async function fetchPinnedCrs(
  baseUrl: string,
  options: { fetchImpl?: typeof fetch } = {},
): Promise<PinnedCrs> {
  const doFetch = options.fetchImpl ?? globalThis.fetch;
  if (typeof doFetch !== "function") throw new Error("no fetch in this runtime: a browser loader needs one");
  const base = baseUrl.replace(/\/+$/, "");
  const files = {} as Record<(typeof CRS_FILES)[number], Uint8Array>;
  let bytes = 0;
  for (const name of CRS_FILES) {
    const url = `${base}/${name}`;
    const response = await doFetch(url, { cache: "no-store" });
    if (!response.ok) {
      throw new Error(`${name} was not served: ${url} answered ${response.status}. The reference string is fetched from the origin the caller named, and a missing file is not a smaller one`);
    }
    const data = new Uint8Array(await response.arrayBuffer());
    const digest = await sha256Hex(data);
    const pinned = PINNED_CRS_SHA256[name];
    if (digest !== pinned) {
      throw new Error(`${name} from ${url} hashes to ${digest}, not the pinned ${pinned}: this package proves with the pinned reference string and not with whatever an origin served`);
    }
    files[name] = data;
    bytes += data.byteLength;
  }
  return { baseUrl: base, files, bytes };
}
