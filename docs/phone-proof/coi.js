// SPDX-License-Identifier: MIT
// Copyright 2020 Guido Zuidhof and contributors (coi-serviceworker), adapted here.
//
// Register the isolation worker and reload once, so the page the reader is looking at is already cross-origin
// isolated when the module below asks for shared memory. A document's isolation is fixed when it is loaded, so the
// first load can only hand the worker the next one: that is the reload, and it happens once because the reloaded
// page is already controlled.

export async function ensureIsolated() {
  if (globalThis.crossOriginIsolated) return true;
  if (!("serviceWorker" in navigator)) return false;
  const wasControlled = Boolean(navigator.serviceWorker.controller);
  await navigator.serviceWorker.register("./coi-serviceworker.js", { scope: "./" });
  await navigator.serviceWorker.ready;
  if (!wasControlled) {
    window.location.reload();
    return false;
  }
  return globalThis.crossOriginIsolated;
}
