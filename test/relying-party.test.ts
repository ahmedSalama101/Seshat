// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The reference relying party (R-037).
 *
 * R-037's third clause is a verifier that consults the revocation feed. The feed and the bound are mechanisms;
 * consulting is a behaviour, and what has to be true of it is that it happens on every pass, that the decision is
 * recorded with the reason it came from, that a feed which was rewound is refused rather than accepted as the only
 * history, and that an unreadable feed is a refusal for that pass and not the end of the loop.
 */

import assert from "node:assert/strict";
import { createServer } from "node:http";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { spawnForTest as spawn, waitForChildForTest } from "./fixtures/io.js";
import { RelyingParty, type RelyingPartyDecision } from "../src/relying-party.js";
import { RevocationFeed, type FeedConsultation } from "../src/revocation-feed.js";

const SUBJECT = `did:seshat:${"c".repeat(64)}`;
const NOW = new Date("2026-12-30T12:00:00.000Z");

/** A feed that carries what a test tells it to, and can be told to be unreadable. */
function feedOf(): { feed: RevocationFeed; consult: (pinned?: { serial: number; hash: string; at: string }) => Promise<FeedConsultation> } {
  const feed = new RevocationFeed();
  return {
    feed,
    consult: async (pinned) => ({ snapshot: { entries: feed.list(), head: feed.head() }, ...(pinned === undefined ? {} : { pinnedHead: pinned }) }),
  };
}

function party(consult: (pinned?: { serial: number; hash: string; at: string }) => Promise<FeedConsultation>, decisions: RelyingPartyDecision[]) {
  return new RelyingParty({
    subjectDid: SUBJECT,
    consult,
    record: (decision) => decisions.push(decision),
    now: () => NOW,
  });
}

test("a pass over a clean feed accepts and records the reason it accepted on", async () => {
  const { feed, consult } = feedOf();
  feed.append("record-1", { sub: `did:seshat:${"d".repeat(64)}`, at: NOW, effectiveAt: "2026-12-30T13:00:00.000Z" });
  const decisions: RelyingPartyDecision[] = [];
  const decision = await party(consult, decisions).poll();

  assert.equal(decision.decision, "accept", decision.reason);
  assert.equal(decision.feedSerial, 1);
  assert.ok(decision.feedHead, "the decision did not record the head it decided on");
  assert.match(decision.reason, /consulted the feed at serial 1/, `the reason did not say what it consulted: ${decision.reason}`);
  assert.deepEqual(decisions, [decision], "the party did not record the decision it made");
});

test("a feed that carries this subject's revocation refuses it, and the record names the serial", async () => {
  const { feed, consult } = feedOf();
  feed.append("record-1", { sub: SUBJECT, at: NOW, effectiveAt: "2026-12-30T12:30:00.000Z" });
  const decisions: RelyingPartyDecision[] = [];
  const decision = await party(consult, decisions).poll();

  assert.equal(decision.decision, "refuse", decision.reason);
  assert.equal(decision.revokedAtSerial, 1, "the refusal did not say which entry revoked the subject");
  assert.match(decision.reason, /revoked by the feed at serial 1/, `the reason did not say the feed revoked it: ${decision.reason}`);
});

test("a feed that went backwards is refused on the pass that sees it, not accepted as the only history", async () => {
  const forward = new RevocationFeed();
  forward.append("record-1", { sub: `did:seshat:${"d".repeat(64)}`, at: NOW, effectiveAt: "2026-12-30T13:00:00.000Z" });
  forward.append("record-2", { sub: `did:seshat:${"e".repeat(64)}`, at: NOW, effectiveAt: "2026-12-30T13:00:00.000Z" });

  // The same feed after it was rewound: one entry, a different history, a head this party has already passed.
  const rewound = new RevocationFeed();
  rewound.append("record-1", { sub: `did:seshat:${"d".repeat(64)}`, at: NOW, effectiveAt: "2026-12-30T13:00:00.000Z" });

  let reads = 0;
  const decisions: RelyingPartyDecision[] = [];
  const subject = new RelyingParty({
    subjectDid: SUBJECT,
    consult: async (pinned) => {
      reads += 1;
      const feed = reads === 1 ? forward : rewound;
      return { snapshot: { entries: feed.list(), head: feed.head() }, ...(pinned === undefined ? {} : { pinnedHead: pinned }) };
    },
    record: (decision) => decisions.push(decision),
    now: () => NOW,
  });

  const first = await subject.poll();
  assert.equal(first.decision, "accept", first.reason);
  const second = await subject.poll();
  assert.equal(second.decision, "refuse", `a rewound feed was accepted: ${second.reason}`);
  assert.match(second.reason, /gone backwards|rewritten/i, `the refusal did not say the feed moved: ${second.reason}`);
  assert.equal(second.changed, true, "the record did not mark the pass that changed the decision");
});

test("an unreadable feed is a refusal for that pass, and the loop keeps asking", async () => {
  const decisions: RelyingPartyDecision[] = [];
  let reads = 0;
  const { feed } = feedOf();
  feed.append("record-1", { sub: `did:seshat:${"d".repeat(64)}`, at: NOW, effectiveAt: "2026-12-30T13:00:00.000Z" });

  const subject = new RelyingParty({
    subjectDid: SUBJECT,
    consult: async () => {
      reads += 1;
      if (reads === 1) throw new Error("the feed host is down");
      return { snapshot: { entries: feed.list(), head: feed.head() } };
    },
    record: (decision) => decisions.push(decision),
    now: () => NOW,
  });

  const first = await subject.poll();
  assert.equal(first.decision, "refuse", "an unreadable feed was read as a clean passport");
  assert.match(first.reason, /could not be read/);
  assert.match(first.reason, /the feed host is down/, "the refusal did not carry the reason the read failed");

  const second = await subject.poll();
  assert.equal(second.decision, "accept", "the loop stopped asking after one unreadable pass");
  assert.equal(second.changed, true);
});

test("the loop runs more than once and stops when told to", async () => {
  const { feed, consult } = feedOf();
  feed.append("record-1", { sub: `did:seshat:${"d".repeat(64)}`, at: NOW, effectiveAt: "2026-12-30T13:00:00.000Z" });
  const decisions: RelyingPartyDecision[] = [];
  const subject = new RelyingParty({
    subjectDid: SUBJECT,
    consult,
    record: (decision) => decisions.push(decision),
    now: () => NOW,
    intervalMs: 20,
  });

  subject.start();
  const deadline = Date.now() + 5_000;
  while (Date.now() < deadline && decisions.length < 3) await new Promise((resolve) => setTimeout(resolve, 10));
  subject.stop();
  const after = decisions.length;
  await new Promise((resolve) => setTimeout(resolve, 60));

  assert.ok(after >= 3, `the loop made ${after} decision(s) in five seconds at 20ms`);
  assert.equal(decisions.length, after, "the loop kept running after stop()");
  for (const decision of decisions) assert.equal(decision.decision, "accept", decision.reason);
});

test("the script runs as a loop against a feed over HTTP and keeps a decision log", async () => {
  // The feed is live for this test: the script runs on the real clock, and a head carried at a fixed instant is
  // stale by the time it reads it, which is a refusal - correctly - for a reason this test is not about.
  const feed = new RevocationFeed();
  const carriedAt = new Date();
  feed.append("record-1", { sub: `did:seshat:${"d".repeat(64)}`, at: carriedAt, effectiveAt: new Date(carriedAt.getTime() + 3_600_000).toISOString() });
  const server = createServer((_request, response) => {
    response.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ entries: feed.list(), head: feed.head() }));
  });
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  const address = server.address();
  const port = typeof address === "object" && address !== null ? address.port : 0;

  const dir = mkdtempSync(join(tmpdir(), "relying-party-"));
  const out = join(dir, "decisions.jsonl");
  const child = spawn(process.execPath, [join(process.cwd(), "scripts", "relying-party.mjs"), "--feed", `http://127.0.0.1:${port}/feed`, "--did", SUBJECT, "--interval", "1", "--out", out], {
    stdio: ["ignore", "pipe", "pipe"],
  });
  let stdout = "";
  child.stdout?.on("data", (chunk: Buffer) => {
    stdout += chunk.toString();
  });
  const deadline = Date.now() + 20_000;
  while (Date.now() < deadline && (stdout.match(/relying-party: accept/g) ?? []).length < 2) {
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  child.kill("SIGTERM");
  await waitForChildForTest(child);
  server.close();

  const lines = readFileSync(out, "utf8").trim().split("\n").filter((line) => line !== "");
  assert.ok(lines.length >= 2, `the script recorded ${lines.length} decision(s); stdout was ${JSON.stringify(stdout)}`);
  const first = JSON.parse(lines[0] as string) as { decision: string; reason: string; feedSerial: number | null; subjectDid: string };
  assert.equal(first.decision, "accept", first.reason);
  assert.equal(first.subjectDid, SUBJECT);
  assert.equal(first.feedSerial, 1);
  rmSync(dir, { recursive: true, force: true });
});
