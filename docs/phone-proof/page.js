// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Prove one claim on this device and print what it cost (R-047).
 *
 * The numbers the requirement is about are proving and verification time on the device a claim is meant for. This
 * page is that device: it runs the same circuit and the same proof system the package runs, in the phone's own
 * browser, and prints the timings on the screen so they can be read and photographed.
 *
 * What it does not do: send anything anywhere or touch any account. The only requests are for the page's own
 * assets, served from the same origin. It keeps nothing about the reader: the proof system caches its own
 * reference string in IndexedDB, and that cache is the only thing written.
 *
 * The input encoding mirrors `zk/src/circuit.ts`'s `encodeInputs`; it is copied rather than imported because that
 * module reads files with `node:fs` at import time and cannot load in a browser.
 */

import { Barretenberg, UltraHonkBackend } from "@aztec/bb.js";
import { Noir } from "@noir-lang/noir_js";

const MAX_ENTRIES = 16;
const out = document.getElementById("result");
const button = document.getElementById("run");

const nav = performance.getEntriesByType("navigation")[0];
const loadedAt = nav ? nav.loadEventEnd || nav.duration : performance.now();

function say(text) {
  out.textContent = text;
}

/** One window of log entries and the statement proved about it, the same shape `zk/scripts/measure.mjs` uses. */
const window = {
  entries: Array.from({ length: 8 }, (_unused, i) => ({ id: String(100 + i), kind: 1, severity: 0, time: 1700000100 + i * 60 })),
  start: 1700000000,
  end: 1700010000,
};
const statement = {
  claim: "no-P0-incident",
  issuerField: "12345",
  issuer: "did:seshat:measure",
  windowStart: 1700000000,
  windowEnd: 1700010000,
};

function encodeInputs() {
  const pad = (values, empty) => Array.from({ length: MAX_ENTRIES }, (_unused, i) => (i < values.length ? values[i] : empty));
  return {
    entry_ids: pad(window.entries.map((entry) => entry.id), "0"),
    entry_kind: pad(window.entries.map((entry) => entry.kind), 0),
    entry_severity: pad(window.entries.map((entry) => entry.severity), 0),
    entry_time: pad(window.entries.map((entry) => entry.time), 0),
    present: pad(window.entries.map(() => true), false),
    log_issuer: statement.issuerField,
    window_start: String(window.start),
    window_end: String(window.end),
  };
}

const device = () => {
  const ua = navigator.userAgent;
  const chrome = /Chrome\/([\d.]+)/.exec(ua);
  const android = /Android ([\d.]+)/.exec(ua);
  const cores = navigator.hardwareConcurrency ?? "?";
  const memory = navigator.deviceMemory ?? navigator.deviceMemoryBytes ?? "?";
  return [
    `${chrome ? `Chrome ${chrome[1]}` : ua}`,
    `${android ? `Android ${android[1]}` : "not Android"}`,
    `${cores} logical core(s)`,
    `deviceMemory ${memory} GB`,
    `isolated ${globalThis.crossOriginIsolated === true ? "yes" : "no"}`,
  ].join(", ");
};

async function measure() {
  button.disabled = true;
  const startedAt = performance.now();
  try {
    say("loading the circuit…");
    const artifactStart = performance.now();
    const artifact = await (await fetch("./artifacts/no_p0.json")).json();
    const artifactMs = performance.now() - artifactStart;

    say("starting the proof system (the first call compiles the wasm and reads the reference string)…");
    const setupStart = performance.now();
    // `crsPath` is a URL in the browser: the reference string comes from this server, not from a vendor's CDN.
    const api = await Barretenberg.new({ threads: 1, crsPath: "./crs/" });
    const setupMs = performance.now() - setupStart;

    say("computing the witness…");
    const witnessStart = performance.now();
    const noir = new Noir(artifact);
    const { witness } = await noir.execute(encodeInputs());
    const witnessMs = performance.now() - witnessStart;

    say("proving…");
    const proveStart = performance.now();
    const backend = new UltraHonkBackend(artifact.bytecode, api);
    const proof = await backend.generateProof(witness);
    const proveMs = performance.now() - proveStart;

    say("verifying…");
    const verifyStart = performance.now();
    const verified = await backend.verifyProof(proof);
    const verifyMs = performance.now() - verifyStart;

    const totalMs = performance.now() - startedAt;
    await api.destroy();

    say(
      [
        `device        ${device()}`,
        "",
        `page loaded   ${Math.round(loadedAt)} ms (navigation timing)`,
        `circuit       ${Math.round(artifactMs)} ms`,
        `proof system  ${Math.round(setupMs)} ms (wasm compile and reference string)`,
        `witness       ${Math.round(witnessMs)} ms`,
        `proving       ${Math.round(proveMs)} ms`,
        `verification  ${Math.round(verifyMs)} ms`,
        `total         ${Math.round(totalMs)} ms`,
        "",
        `proof         ${proof.proof.length} bytes`,
        `verified      ${verified ? "yes" : "NO"}`,
        "",
        "paper bounds (KRS-000 FR-010.2 proving, FR-010.3 verification): 800 ms, 100 ms",
        `proving       ${proveMs <= 800 ? "inside" : "OVER"} the bound`,
        `verification  ${verifyMs <= 100 ? "inside" : "OVER"} the bound`,
      ].join("\n"),
    );
  } catch (error) {
    say(`failed: ${error instanceof Error ? error.message : String(error)}\n\n${error instanceof Error && error.stack ? error.stack : ""}`);
  } finally {
    button.disabled = false;
  }
}

button.addEventListener("click", () => {
  void measure();
});
say(`ready: ${device()}\npage loaded in ${Math.round(loadedAt)} ms\n\npress the button to prove one claim on this device`);
