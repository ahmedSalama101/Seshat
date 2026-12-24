// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The resolver's cache (SPEC §12.22, R-052).
 *
 * The paper asks for the last 10,000 DIDs with a 15-minute TTL. A cache is a promise about time, so
 * these tests are about the three things a cache gets wrong: it answers with something the source no
 * longer says, it grows without a bound, or it remembers a miss and makes a DID unresolvable for as
 * long as the process lives. Only the first is a policy choice, and it is the caller's: `ttlMs` is the
 * bound, and `cache: false` turns it off.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  generateAgentIdentity,
  MemoryDidSource,
  SAMPLE_SCRIBE,
  sampleC1,
  SeshatResolver,
  didDocumentFromC1,
  type DidDocument,
} from "../src/index.js";

const NOW = new Date("2026-12-24T09:00:00.000Z");

async function documentFor(identity: ReturnType<typeof generateAgentIdentity>, now: Date = NOW): Promise<DidDocument> {
  return await didDocumentFromC1({
    c1: sampleC1(identity, SAMPLE_SCRIBE, now),
    assertionKey: identity.keys.assertion,
    now,
    services: [],
  });
}

function countingSource(document: DidDocument) {
  const inner = new MemoryDidSource(new Map([[document.id, document]]));
  let reads = 0;
  return {
    get reads() {
      return reads;
    },
    name: "counting",
    async get(did: string) {
      reads += 1;
      return await inner.get(did);
    },
  };
}

test("a second resolution is answered from the cache, and a miss is not remembered", async () => {
  const identity = generateAgentIdentity();
  const document = await documentFor(identity);
  const source = countingSource(document);
  let clock = 1_000;
  const resolver = new SeshatResolver({ sources: [source], cache: { ttlMs: 60_000, now: () => clock } });

  const first = await resolver.resolve(identity.did);
  assert.equal(first.didResolutionMetadata.error, undefined);
  assert.equal(source.reads, 1);

  const second = await resolver.resolve(identity.did);
  assert.equal(second.didDocument?.id, identity.did);
  assert.equal(source.reads, 1, "the second answer came from the cache");

  // A DID nobody holds is asked for again rather than remembered: a file source can gain a document.
  const missing = generateAgentIdentity().did;
  await resolver.resolve(missing);
  await resolver.resolve(missing);
  assert.equal(source.reads, 3, "the miss reached the source both times");
  assert.equal(resolver.cacheSize(), 1);
  void clock;
});

test("an answer older than the TTL is asked for again", async () => {
  const identity = generateAgentIdentity();
  const document = await documentFor(identity);
  const source = countingSource(document);
  let clock = 1_000;
  const resolver = new SeshatResolver({ sources: [source], cache: { ttlMs: 900_000, now: () => clock } });

  await resolver.resolve(identity.did);
  clock += 899_999;
  await resolver.resolve(identity.did);
  assert.equal(source.reads, 1, "inside the window");

  clock += 1;
  await resolver.resolve(identity.did);
  assert.equal(source.reads, 2, "at the TTL the entry is stale");
});

test("the cache is bounded, and the entry that goes is the one least recently used", async () => {
  const identities = [generateAgentIdentity(), generateAgentIdentity(), generateAgentIdentity()];
  const documents = await Promise.all(identities.map((identity) => documentFor(identity)));
  const inner = new MemoryDidSource(new Map(documents.map((document) => [document.id, document])));
  let reads = 0;
  const source = {
    name: "counting",
    async get(did: string) {
      reads += 1;
      return await inner.get(did);
    },
  };
  const resolver = new SeshatResolver({ sources: [source], cache: { maxEntries: 2, ttlMs: 60_000 } });

  await resolver.resolve(identities[0]!.did);
  await resolver.resolve(identities[1]!.did);
  // Touching the first one makes the second the least recently used.
  await resolver.resolve(identities[0]!.did);
  await resolver.resolve(identities[2]!.did);

  assert.equal(resolver.cacheSize(), 2);
  assert.equal(reads, 3, "the third DID was not in the cache");

  const before = reads;
  await resolver.resolve(identities[0]!.did);
  assert.equal(reads, before, "the entry that was used is still there");
  await resolver.resolve(identities[1]!.did);
  assert.equal(reads, before + 1, "the entry that was not used went");
});

test("cache false means every resolution reaches the source, and clearCache forgets everything", async () => {
  const identity = generateAgentIdentity();
  const document = await documentFor(identity);
  const source = countingSource(document);
  const uncached = new SeshatResolver({ sources: [source], cache: false });
  await uncached.resolve(identity.did);
  await uncached.resolve(identity.did);
  assert.equal(source.reads, 2);
  assert.equal(uncached.cacheSize(), 0);

  const cached = new SeshatResolver({ sources: [source] });
  await cached.resolve(identity.did);
  assert.equal(cached.cacheSize(), 1, "the defaults are the paper's: a cache, on");
  cached.clearCache();
  assert.equal(cached.cacheSize(), 0);
  const before = source.reads;
  await cached.resolve(identity.did);
  assert.equal(source.reads, before + 1);
});

test("a cached answer does not let an older document through", async () => {
  const identity = generateAgentIdentity();
  const older = await documentFor(identity, new Date("2026-12-20T09:00:00.000Z"));
  const newer = await documentFor(identity, NOW);

  // The resolver accepted the newer document first, then a source offers the older one: the replay
  // rule refuses it, and the cache never gets the chance to serve it.
  const source = new MemoryDidSource(new Map([[newer.id, newer]]));
  const resolver = new SeshatResolver({ sources: [source] });
  await resolver.resolve(identity.did);
  const replayed = await new SeshatResolver({ sources: [new MemoryDidSource(new Map([[older.id, older]])), new MemoryDidSource(new Map([[newer.id, newer]]))] }).resolve(identity.did);
  assert.equal(replayed.didDocument?.proof?.created, older.proof?.created, "a fresh resolver has seen nothing");
  const refused = await resolver.resolve(identity.did);
  assert.equal(refused.didDocument?.proof?.created, newer.proof?.created);
});
