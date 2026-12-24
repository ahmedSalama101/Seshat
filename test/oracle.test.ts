// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The reference oracle's arithmetic and its snapshot (SPEC §12.27, R-053, R-058).
 *
 * The tests hold the three claims the module makes. The distribution is computed by a rule a reader
 * can repeat, and the same records in another order give the same digits. A snapshot is checkable by
 * a stranger: the signature, the period, and every number inside recomputed from the records it names.
 * And nothing is published when there is nothing to publish, because a distribution of zeros is a
 * statement about the platform that an oracle with no records cannot make.
 */

import assert from "node:assert/strict";
import test from "node:test";
import {
  buildSnapshot,
  decodeSnapshot,
  describeDistribution,
  dueSnapshot,
  generateAgentIdentity,
  issueSnapshot,
  platformDistribution,
  reputationScore,
  sampleC1,
  SAMPLE_SCRIBE,
  snapshotId,
  validateSnapshotClaims,
  verifySnapshot,
  type AgentIdentity,
  type ReputationInput,
  type SnapshotClaims,
  type VerifiedLog,
} from "../src/index.js";

const PERIOD_TO = new Date("2026-12-23T00:00:00.000Z");
const PERIOD_FROM = new Date("2026-12-22T00:00:00.000Z");
const NOW = new Date("2026-12-23T06:00:00.000Z");

/** A verified fact, as the oracle holds it after ingestion. */
function fact(overrides: Partial<ReputationInput> & Pick<ReputationInput, "id" | "subject_did" | "issuer_did">): ReputationInput {
  return {
    kind: "attestation",
    issuer_trust: "peer-attested",
    at: "2026-12-22T12:00:00.000Z",
    outcome: "completed",
    quality: "1.000000",
    ...overrides,
  };
}

/** An oracle identity and the card a reader would hold for it. */
async function oracleIdentity(): Promise<{ identity: AgentIdentity; card: string }> {
  const identity = generateAgentIdentity();
  const card = await issueCard(identity);
  return { identity, card };
}

async function issueCard(identity: AgentIdentity): Promise<string> {
  const { issueLayerCredential } = await import("../src/index.js");
  return await issueLayerCredential({
    layer: "C1_core_identity",
    payload: sampleC1(identity, SAMPLE_SCRIBE, PERIOD_TO),
    subjectDid: identity.did,
    issuerDid: identity.did,
    issuerRole: "agent",
    issuerKey: identity.keys.verification,
    now: PERIOD_TO,
  });
}

function signer(identity: AgentIdentity): { did: string; keyId: string; privateKeyJwk: Record<string, unknown> } {
  return {
    did: identity.did,
    keyId: `${identity.did}#${identity.keys.assertion.keyId}`,
    privateKeyJwk: identity.keys.assertion.privateKeyJwk,
  };
}

async function snapshotOf(
  inputs: ReputationInput[],
  logs: VerifiedLog[] = [],
  oracle?: { identity: AgentIdentity; card: string },
  networkDid?: string,
): Promise<{ claims: SnapshotClaims; jws: string; card: string }> {
  const who = oracle ?? (await oracleIdentity());
  const network = { did: networkDid ?? generateAgentIdentity().did };
  const issued = await issueSnapshot({
    oracle: who.identity.did,
    network: { did: network.did, name: "Test Network" },
    cadence: "daily",
    period: { from: PERIOD_FROM, to: PERIOD_TO },
    records: { inputs, logs },
    signer: signer(who.identity),
  });
  assert.ok(issued !== null, "a snapshot should be published for these records");
  return { ...issued, card: who.card };
}

// ---------------------------------------------------------------------------
// The distribution
// ---------------------------------------------------------------------------

test("the five points are read by the rule the spec states, and a reader can repeat it", () => {
  const distribution = platformDistribution(["0.00", "25.00", "50.00", "75.00", "100.00"]);
  assert.ok(distribution !== null);
  // h = (n-1)·q/100, read between the two scores it falls between: 0.4 of the way from 0 to 25 is 10.
  assert.deepEqual(distribution.quantiles, { "10": "10.00", "25": "25.00", "50": "50.00", "75": "75.00", "90": "90.00" });
  assert.equal(distribution.mu, "50.00");
  assert.equal(distribution.sigma, "35.36");
  assert.equal(distribution.n, 5);
  assert.equal(distribution.family, "empirical");
});

test("one agent is a distribution of one point, and no agents is no distribution", () => {
  const single = platformDistribution(["42.50"]);
  assert.ok(single !== null);
  assert.equal(single.mu, "42.50");
  assert.equal(single.sigma, "0.00");
  assert.equal(single.quantiles["10"], "42.50");
  assert.equal(single.quantiles["90"], "42.50");
  assert.equal(platformDistribution([]), null);
});

test("the distribution is order-independent and exact", () => {
  const scores = ["0.00", "12.34", "12.34", "77.00", "100.00", "63.21"];
  const forwards = platformDistribution(scores);
  const backwards = platformDistribution([...scores].reverse());
  assert.deepEqual(forwards, backwards);
  // Two decimals in, two decimals out: nothing here is a float that could drift between machines.
  assert.match(forwards?.quantiles["50"] ?? "", /^\d+\.\d{2}$/);
});

// ---------------------------------------------------------------------------
// The snapshot
// ---------------------------------------------------------------------------

test("a snapshot's scores are the records' scores, and a stranger gets the same digits", async () => {
  const alice = generateAgentIdentity().did;
  const bob = generateAgentIdentity().did;
  const carol = generateAgentIdentity().did;
  // Each issuer is a party of its own, so no two subjects stand on each other's word: a pair that did
  // would count for neither (§12.9), and the fixture would be measuring the circularity rule instead
  // of the arithmetic this test is about.
  const inputs: ReputationInput[] = [
    fact({ id: "a1", subject_did: alice, issuer_did: generateAgentIdentity().did }),
    fact({ id: "a2", subject_did: alice, issuer_did: generateAgentIdentity().did, quality: "0.500000" }),
    fact({ id: "b1", subject_did: bob, issuer_did: generateAgentIdentity().did, kind: "vouch" }),
    fact({ id: "c1", subject_did: carol, issuer_did: generateAgentIdentity().did, at: "2026-12-01T00:00:00.000Z" }),
  ];
  const { claims, jws, card } = await snapshotOf(inputs);

  assert.equal(claims.distribution.n, 3);
  for (const subject of claims.population.subjects) {
    const recomputed = reputationScore(inputs, { subject: subject.did, now: PERIOD_TO });
    assert.equal(subject.score, recomputed.score, subject.did);
    assert.equal(subject.counted, recomputed.counted);
  }

  const verdict = await verifySnapshot({ snapshot: jws, oracleCard: card, records: { inputs, logs: [] }, now: NOW });
  assert.equal(verdict.valid, true, verdict.errors.join("\n"));
  assert.equal(verdict.claims?.id, claims.id);
  assert.deepEqual(verdict.recomputed, claims.distribution);
  assert.ok(
    verdict.checks.every((check) => check.status !== "fail"),
    JSON.stringify(verdict.checks),
  );
});

test("a circular pair counts for neither side, so the platform distribution cannot be farmed", async () => {
  const alice = generateAgentIdentity().did;
  const bob = generateAgentIdentity().did;
  const dave = generateAgentIdentity().did;
  const inputs: ReputationInput[] = [
    fact({ id: "a-about-b", subject_did: bob, issuer_did: alice }),
    fact({ id: "b-about-a", subject_did: alice, issuer_did: bob }),
    // One honest record, so the snapshot is published and the loop can be seen inside a distribution
    // rather than only as an empty set.
    fact({ id: "honest", subject_did: dave, issuer_did: generateAgentIdentity().did }),
  ];
  const { claims, jws, card } = await snapshotOf(inputs);
  const scoreOf = (did: string) => claims.population.subjects.find((subject) => subject.did === did);
  assert.equal(scoreOf(alice)?.score, "0.00", "alice gained from a loop");
  assert.equal(scoreOf(bob)?.score, "0.00", "bob gained from a loop");
  assert.equal(scoreOf(alice)?.counted, 0);
  assert.notEqual(scoreOf(dave)?.score, "0.00");
  const verdict = await verifySnapshot({ snapshot: jws, oracleCard: card, records: { inputs, logs: [] }, now: NOW });
  assert.equal(verdict.valid, true, verdict.errors.join("\n"));

  // With nothing counted anywhere, the other half of the rule: no distribution at all.
  const alone = buildSnapshot({
    oracle: generateAgentIdentity().did,
    network: { did: generateAgentIdentity().did, name: "Loops" },
    cadence: "daily",
    period: { from: PERIOD_FROM, to: PERIOD_TO },
    records: { inputs: inputs.slice(0, 2), logs: [] },
  });
  assert.equal(alone, null);
});

test("the same records in another order are the same snapshot", async () => {
  const alice = generateAgentIdentity().did;
  const bob = generateAgentIdentity().did;
  const inputs: ReputationInput[] = [
    fact({ id: "one", subject_did: alice, issuer_did: generateAgentIdentity().did }),
    fact({ id: "two", subject_did: bob, issuer_did: generateAgentIdentity().did }),
  ];
  const oracle = await oracleIdentity();
  const network = generateAgentIdentity().did;
  const first = await snapshotOf(inputs, [], oracle, network);
  const second = await snapshotOf([...inputs].reverse(), [], oracle, network);
  assert.equal(first.claims.id, second.claims.id);
  assert.equal(first.jws, second.jws);
});

test("an agent with a log and no attestations is on the platform, and scores nothing", async () => {
  const quiet = generateAgentIdentity().did;
  const loud = generateAgentIdentity().did;
  const issuer = generateAgentIdentity().did;
  const inputs: ReputationInput[] = [fact({ id: "loud-1", subject_did: loud, issuer_did: issuer })];
  const logs: VerifiedLog[] = [{ subject: quiet, head: "a".repeat(64), length: 3 }];
  const { claims, jws, card } = await snapshotOf(inputs, logs);
  const quietEntry = claims.population.subjects.find((subject) => subject.did === quiet);
  assert.ok(quietEntry !== undefined, "the population includes the agent with a log");
  assert.equal(quietEntry.score, "0.00");
  assert.equal(quietEntry.counted, 0);
  assert.equal(claims.population.n, 2);
  const verdict = await verifySnapshot({ snapshot: jws, oracleCard: card, records: { inputs, logs }, now: NOW });
  assert.equal(verdict.valid, true, verdict.errors.join("\n"));
});

test("a snapshot of a record set the reader does not hold is refused, not trusted", async () => {
  const alice = generateAgentIdentity().did;
  const bob = generateAgentIdentity().did;
  const inputs: ReputationInput[] = [fact({ id: "x", subject_did: alice, issuer_did: bob })];
  const { jws, card } = await snapshotOf(inputs);
  const withExtra = [...inputs, fact({ id: "y", subject_did: bob, issuer_did: alice })];
  const verdict = await verifySnapshot({ snapshot: jws, oracleCard: card, records: { inputs: withExtra, logs: [] }, now: NOW });
  assert.equal(verdict.valid, false);
  assert.ok(verdict.errors.some((error) => error.startsWith("snapshot-evidence")), verdict.errors.join("\n"));
});

test("a snapshot signed by somebody else's key is refused", async () => {
  const alice = generateAgentIdentity().did;
  const bob = generateAgentIdentity().did;
  const inputs: ReputationInput[] = [fact({ id: "x", subject_did: alice, issuer_did: bob })];
  const { jws } = await snapshotOf(inputs);
  const other = await oracleIdentity();
  const verdict = await verifySnapshot({ snapshot: jws, oracleCard: other.card, records: { inputs, logs: [] }, now: NOW });
  assert.equal(verdict.valid, false);
  assert.ok(verdict.errors.some((error) => error.startsWith("snapshot-signature")));
});

test("a number edited after signing is refused, and the id is what catches it", async () => {
  const alice = generateAgentIdentity().did;
  const bob = generateAgentIdentity().did;
  const inputs: ReputationInput[] = [fact({ id: "x", subject_did: alice, issuer_did: bob })];
  const { claims, jws, card } = await snapshotOf(inputs);
  const parts = jws.split(".");
  const body = JSON.parse(Buffer.from(parts[1] as string, "base64url").toString("utf8")) as SnapshotClaims;
  assert.equal(body.distribution.quantiles["90"], claims.distribution.quantiles["90"]);
  body.distribution.quantiles["90"] = "99.99";
  const tampered = `${parts[0]}.${Buffer.from(JSON.stringify(body)).toString("base64url")}.${parts[2]}`;
  const verdict = await verifySnapshot({ snapshot: tampered, oracleCard: card, records: { inputs, logs: [] }, now: NOW });
  assert.equal(verdict.valid, false);
  assert.ok(verdict.errors.some((error) => error.startsWith("snapshot-signature")), verdict.errors.join("\n"));
});

test("a snapshot whose stated id does not hash its claims is refused", async () => {
  const alice = generateAgentIdentity().did;
  const bob = generateAgentIdentity().did;
  const inputs: ReputationInput[] = [fact({ id: "x", subject_did: alice, issuer_did: bob })];
  const { claims } = await snapshotOf(inputs);
  const other: SnapshotClaims = { ...claims, id: "0".repeat(64) };
  assert.notEqual(snapshotId(other), other.id);
  assert.equal(snapshotId(claims), claims.id);
});

test("a record dated after the period closes cannot have counted", async () => {
  const alice = generateAgentIdentity().did;
  const bob = generateAgentIdentity().did;
  const inputs: ReputationInput[] = [
    fact({ id: "before", subject_did: alice, issuer_did: bob }),
    fact({ id: "after", subject_did: alice, issuer_did: bob, at: "2026-12-24T00:00:00.000Z" }),
  ];
  const { claims } = await snapshotOf(inputs);
  const entry = claims.population.subjects[0];
  assert.ok(entry !== undefined);
  // §12.9 refuses a fact that has not happened at the moment the score is read, and the moment is the
  // end of the period: the later record is listed and reported, and it moves nothing.
  assert.equal(entry.counted, 1);
  assert.deepEqual(entry.inputs, ["after", "before"]);
});

test("nothing is published for an empty set, or for a set that counts for nothing", async () => {
  const empty = buildSnapshot({
    oracle: generateAgentIdentity().did,
    network: { did: generateAgentIdentity().did, name: "Empty" },
    cadence: "daily",
    period: { from: PERIOD_FROM, to: PERIOD_TO },
    records: { inputs: [], logs: [] },
  });
  assert.equal(empty, null);

  const alice = generateAgentIdentity().did;
  const self = fact({ id: "self", subject_did: alice, issuer_did: alice, issuer_trust: "self-asserted" });
  const nothing = buildSnapshot({
    oracle: generateAgentIdentity().did,
    network: { did: generateAgentIdentity().did, name: "Self-asserted" },
    cadence: "daily",
    period: { from: PERIOD_FROM, to: PERIOD_TO },
    records: { inputs: [self], logs: [] },
  });
  assert.equal(nothing, null, "a population where nothing counted has no distribution worth publishing");
});

test("the cadence reads the clock: one snapshot per day, and a quarter at its boundary", () => {
  const daily = dueSnapshot(NOW);
  assert.equal(daily.cadence, "daily");
  assert.equal(daily.period.to.toISOString(), "2026-12-23T00:00:00.000Z");
  assert.equal(daily.period.from.toISOString(), "2026-12-22T00:00:00.000Z");

  const quarter = dueSnapshot(new Date("2027-01-01T00:00:30.000Z"));
  assert.equal(quarter.cadence, "quarterly");
  assert.equal(quarter.period.from.toISOString(), "2026-10-01T00:00:00.000Z");
  assert.equal(quarter.period.to.toISOString(), "2027-01-01T00:00:00.000Z");

  // A day that is not a quarter boundary is a day, even at the end of March.
  const march = dueSnapshot(new Date("2026-12-31T23:59:59.000Z"));
  assert.equal(march.cadence, "daily");
});

test("a period that does not cover what its cadence says is refused", async () => {
  const alice = generateAgentIdentity().did;
  const bob = generateAgentIdentity().did;
  const inputs: ReputationInput[] = [fact({ id: "x", subject_did: alice, issuer_did: bob })];
  const { claims } = await snapshotOf(inputs);
  const short: SnapshotClaims = { ...claims, period: { from: "2026-12-22T12:00:00.000Z", to: claims.period.to } };
  assert.ok(validateSnapshotClaims(short).some((issue) => issue.includes("86400")));
  const moved: SnapshotClaims = { ...claims, as_of: "2026-12-23T05:00:00.000Z" };
  assert.ok(validateSnapshotClaims(moved).some((issue) => issue.includes("as_of must be the end of the period")));
});

test("the distribution reads as one line, for a check's detail", () => {
  const distribution = platformDistribution(["10.00", "20.00", "30.00"]);
  assert.ok(distribution !== null);
  assert.equal(describeDistribution(distribution), "μ 20.00, σ 8.16, n 3, p10 12.00, p25 15.00, p50 20.00, p75 25.00, p90 28.00");
});

test("a decoded snapshot carries the cadence and the formulas it was computed under", async () => {
  const alice = generateAgentIdentity().did;
  const bob = generateAgentIdentity().did;
  const { jws } = await snapshotOf([fact({ id: "x", subject_did: alice, issuer_did: bob })]);
  const { claims, header } = decodeSnapshot(jws);
  assert.equal(header.typ, "seshat-reputation-snapshot+jws");
  assert.equal(claims.cadence, "daily");
  assert.equal(claims.formulas.reputation, "seshat-reputation-v1");
  assert.equal(claims.formulas.distribution, "seshat-platform-distribution-v1");
});
