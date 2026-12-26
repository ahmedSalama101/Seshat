// SPDX-License-Identifier: MIT
// Copyright 2020 Guido Zuidhof and contributors (coi-serviceworker), adapted here.
//
// A static host cannot send `Cross-Origin-Opener-Policy` and `Cross-Origin-Embedder-Policy`, and without those two
// headers a page is not cross-origin isolated, so the browser refuses `SharedArrayBuffer` - which the proof system's
// wasm needs. This worker sits in front of the page and adds the two headers to every same-origin response, which is
// the one thing a service worker is allowed to do about them.
//
// The page registers it and reloads once; after the reload `crossOriginIsolated` is true.

self.addEventListener("install", () => {
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener("fetch", (event) => {
  const request = event.request;
  // A `only-if-cached` request with a different mode throws in `fetch`, and it is not one of ours.
  if (request.cache === "only-if-cached" && request.mode !== "same-origin") return;
  event.respondWith(
    (async () => {
      const response = await fetch(request);
      // An opaque response cannot carry headers, and re-wrapping one loses the body.
      if (response.status === 0) return response;
      const headers = new Headers(response.headers);
      headers.set("Cross-Origin-Embedder-Policy", "require-corp");
      headers.set("Cross-Origin-Opener-Policy", "same-origin");
      headers.set("Cross-Origin-Resource-Policy", "same-origin");
      return new Response(response.body, {
        status: response.status,
        statusText: response.statusText,
        headers,
      });
    })(),
  );
});
