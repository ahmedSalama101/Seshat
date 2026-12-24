// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Reading a partner's record (SPEC §12.30, R-072, R-074).
 *
 * Three readers, one ontology: reliability, specialisations, trust tier, interaction count and
 * last-verified time. The tests hold the mapping, the refusals, and the one thing a reader must not do -
 * quietly drop a field it does not know.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { readAccord, readGratis, readMizan, readPartnerRecord } from "../src/index.js";

test("each partner's record yields the five things this protocol carries", () => {
  const gratis = readGratis({
    schema: "gratis.agent.v1",
    subject: "did:seshat:abc",
    reliability_score: 0.87,
    domains: ["contract-law-arabic", "compliance"],
    guild_tier: "Gold",
    task_count: 412,
    verified_at: "2026-12-01T00:00:00.000Z",
  });
  assert.deepEqual(
    { reliability: gratis.reliability, tier: gratis.trust_tier, interactions: gratis.interactions, at: gratis.last_verified_at },
    { reliability: 0.87, tier: "gold", interactions: 412, at: "2026-12-01T00:00:00.000Z" },
  );
  assert.deepEqual(gratis.specialisations, ["contract-law-arabic", "compliance"]);
  assert.deepEqual(gratis.unread, []);

  const accord = readAccord({
    schema: "accord.party.v1",
    subject: "did:seshat:abc",
    completion_rate: 0.92,
    scopes: ["drafting"],
    standing: "Preferred",
    agreements: 12,
    last_agreement_at: "2026-11-20T00:00:00.000Z",
  });
  assert.equal(accord.trust_tier, "preferred");
  assert.equal(accord.interactions, 12);

  const mizan = readMizan({
    schema: "mizan.subject.v1",
    subject: "did:seshat:abc",
    reliability: 0.75,
    domains: [],
    tier: "silver",
    verified_tasks: 40,
    last_updated: "2026-12-10T00:00:00.000Z",
  });
  assert.equal(mizan.reliability, 0.75);
  assert.equal(mizan.interactions, 40);
});

test("a field the reader does not know is reported, not dropped", () => {
  const view = readMizan({
    schema: "mizan.subject.v1",
    subject: "did:seshat:abc",
    reliability: 0.5,
    tier: "bronze",
    verified_tasks: 1,
    oracle_note: "an internal comment",
    internal_rank: 7,
  });
  assert.deepEqual(view.unread, ["internal_rank", "oracle_note"]);
  assert.equal(view.reliability, 0.5, "the fields it does know are still read");
});

test("a shape this build has not seen is refused rather than read optimistically", () => {
  assert.throws(
    () => readGratis({ schema: "gratis.agent.v2", subject: "did:seshat:abc" }),
    /this build reads gratis records with schema gratis\.agent\.v1, and this one says "gratis\.agent\.v2"/,
  );
  assert.throws(() => readPartnerRecord("somebody" as never, {}), /this build reads gratis, accord, mizan/);
});

test("a record missing what it must carry, or carrying a wrong type, is refused by name", () => {
  assert.throws(() => readGratis({ schema: "gratis.agent.v1" }), /has to carry subject/);
  assert.throws(
    () => readGratis({ schema: "gratis.agent.v1", subject: "did:seshat:abc", reliability: 1.4 }),
    /reliability is stated between 0 and 1/,
  );
  assert.throws(
    () => readAccord({ schema: "accord.party.v1", subject: "did:seshat:abc", agreements: -1 }),
    /whole count of at least 0/,
  );
  assert.throws(
    () => readMizan({ schema: "mizan.subject.v1", subject: "did:seshat:abc", last_updated: "yesterday" }),
    /must be an RFC 3339 timestamp/,
  );
  assert.throws(() => readGratis("a string"), /is not a record/);
});

test("a partner that states nothing still reads, and says so with nulls rather than zeros", () => {
  const view = readGratis({ schema: "gratis.agent.v1", subject: "did:seshat:abc" });
  assert.equal(view.reliability, null, "no reliability stated is null, not 0: zero is a claim");
  assert.equal(view.interactions, null);
  assert.equal(view.trust_tier, null);
  assert.equal(view.last_verified_at, null);
  assert.deepEqual(view.specialisations, []);
});
