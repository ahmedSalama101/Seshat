// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * C7 from what the network observed (R-027, KRS-006 §3.1).
 *
 * R-027 says the live layer must be produced by monitoring rather than asserted by the agent. These tests
 * hold the three things that makes true: the numbers come from the answers, an agent that does not answer
 * gets no layer at all, and a source that contradicts itself is refused instead of averaged in.
 */

import assert from "node:assert/strict";
import test from "node:test";
import { observeLiveFeed } from "../src/index.js";

const NOW = new Date("2026-12-25T20:00:00.000Z");

/** A fetch that answers from a table, so the test is the observation and not the network. */
function fetchFrom(table: Record<string, { status: number; body: string } | Error>) {
  return async (url: string) => {
    const answer = table[url];
    if (answer === undefined) throw new Error(`the test was asked for ${url}, which it does not answer`);
    if (answer instanceof Error) throw answer;
    return answer;
  };
}

test("the live numbers are the answers', and availability is the share that answered", async () => {
  const observation = await observeLiveFeed({
    sources: [
      { label: "primary", url: "https://agent.example/health" },
      { label: "secondary", url: "https://agent.example/status" },
    ],
    fetch: fetchFrom({
      "https://agent.example/health": { status: 200, body: JSON.stringify({ load: 0.25, capacity: 0.75 }) },
      "https://agent.example/status": { status: 503, body: "" },
    }),
    now: NOW,
  });
  assert.equal(observation.update?.availability, 0.5, "one of two sources answered, and the layer says so");
  assert.equal(observation.update?.current_load, 0.25);
  assert.equal(observation.update?.available_capacity, 0.75);
  assert.deepEqual(observation.answered, ["primary"]);
  assert.deepEqual(observation.refused, [{ source: "secondary", reason: "it answered 503" }]);
  assert.equal(observation.reason, null);
});

test("an agent nothing could observe gets no layer, and the reason says which sources refused", async () => {
  const observation = await observeLiveFeed({
    sources: [{ label: "primary", url: "https://agent.example/health" }],
    fetch: fetchFrom({ "https://agent.example/health": new Error("ECONNREFUSED") }),
    now: NOW,
  });
  assert.equal(observation.update, null, "a monitor that observed nothing has nothing to sign");
  assert.match(observation.reason ?? "", /none of the 1 source\(s\) answered/);
  assert.match(observation.refused[0]?.reason ?? "", /ECONNREFUSED/);
});

test("a source whose own numbers contradict each other is refused, not averaged", async () => {
  await assert.rejects(
    () =>
      observeLiveFeed({
        sources: [{ label: "primary", url: "https://agent.example/health" }],
        fetch: fetchFrom({ "https://agent.example/health": { status: 200, body: JSON.stringify({ load: 0.9, capacity: 0.2 }) } }),
        now: NOW,
      }),
    /publishes a load of 0.9 against a capacity of 0.2/,
  );
});

test("a body that is not JSON is a source that contradicted itself, and one that is empty is a source that answered", async () => {
  const garbled = await observeLiveFeed({
    sources: [
      { label: "primary", url: "https://agent.example/health" },
      { label: "secondary", url: "https://agent.example/status" },
    ],
    fetch: fetchFrom({
      "https://agent.example/health": { status: 200, body: "<html>ok</html>" },
      "https://agent.example/status": { status: 204, body: "" },
    }),
    now: NOW,
  });
  assert.equal(garbled.update?.availability, 0.5);
  assert.match(garbled.refused[0]?.reason ?? "", /a body that is not JSON/);

  // An empty 204 is an answer: it says the agent is up and publishes nothing about load, so the layer carries
  // availability and leaves the numbers it does not know alone.
  const empty = await observeLiveFeed({
    sources: [{ label: "primary", url: "https://agent.example/health" }],
    fetch: fetchFrom({ "https://agent.example/health": { status: 204, body: "" } }),
    now: NOW,
  });
  assert.equal(empty.update?.availability, 1);
  assert.equal("current_load" in (empty.update ?? {}), false);
});

test("a monitor with no sources to observe is a configuration error, not an empty layer", async () => {
  await assert.rejects(
    () => observeLiveFeed({ sources: [], fetch: fetchFrom({}), now: NOW }),
    /a live feed needs at least one source to observe/,
  );
});
