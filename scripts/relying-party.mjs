#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * A relying party that reads a revocation feed in a loop (R-037).
 *
 *   node scripts/relying-party.mjs --feed <url> --did <did> [--interval <seconds>] [--out <decisions.jsonl>]
 *
 * This is the reference the requirement's third clause asks for: not a reader called once, a process that keeps
 * asking and writes down what it decided. Every pass reads the feed, judges it with `readFeedForVerification`,
 * and appends one JSON line: when, what it decided, why in the reading's own words, and the head it decided on.
 * The process keeps the head it accepted, so a feed that was rewound is refused on the pass that sees it.
 *
 * The feed is JSON: `{ "entries": [...], "head": { "serial": n, "hash": "…", "at": "…" } }`. Whatever serves it is
 * the operator's; this reads it over HTTP and treats an unreadable answer as a refusal for that pass.
 *
 * It prints one line per decision to stdout, and the JSON lines go to `--out`, so the log of what this party
 * concluded is a file an operator can keep and a reader can check.
 */

import { appendFileSync } from "node:fs";
import { RelyingParty } from "../dist/src/index.js";

function argument(name, fallback) {
  const index = process.argv.indexOf(`--${name}`);
  if (index === -1) return fallback;
  const value = process.argv[index + 1];
  if (value === undefined || value.startsWith("--")) throw new Error(`--${name} needs a value`);
  return value;
}

const feedUrl = argument("feed", null);
const subjectDid = argument("did", null);
const out = argument("out", "relying-party-decisions.jsonl");
const intervalSeconds = Number(argument("interval", "60"));
if (feedUrl === null) throw new Error("--feed is required: the URL this party reads");
if (subjectDid === null) throw new Error("--did is required: the subject this party decides about");
if (!Number.isFinite(intervalSeconds) || intervalSeconds <= 0) throw new Error("--interval must be a positive number of seconds");

const party = new RelyingParty({
  subjectDid,
  intervalMs: intervalSeconds * 1000,
  consult: async () => {
    const response = await fetch(feedUrl, { cache: "no-store" });
    if (!response.ok) return { snapshot: null, unreachableReason: `${feedUrl} answered ${response.status}` };
    const body = await response.json();
    if (typeof body !== "object" || body === null || !Array.isArray(body.entries) || typeof body.head !== "object") {
      return { snapshot: null, unreachableReason: `${feedUrl} did not answer with a feed` };
    }
    return { snapshot: { entries: body.entries, head: body.head } };
  },
  record: (decision) => {
    appendFileSync(out, `${JSON.stringify(decision)}\n`);
    process.stdout.write(`relying-party: ${decision.decision} ${decision.subjectDid} - ${decision.reason}\n`);
  },
});

// The party's own timer is unref'd, so a host that owns an event loop (a registry, a test runner) can exit without
// it. This script *is* the host, and an unref'd interval on its own lets the process exit after the first pass -
// which it did, and a relying party that decides once and exits is the one-shot reader this exists to replace. So
// the loop is held open here, by a timer that does nothing but keep the process alive.
const hold = setInterval(() => {}, 1 << 30);

for (const signal of ["SIGTERM", "SIGINT"]) {
  process.on(signal, () => {
    party.stop();
    clearInterval(hold);
    process.exit(0);
  });
}

party.start();
