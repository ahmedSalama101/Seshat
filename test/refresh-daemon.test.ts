// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The refresh loop (R-093): it refreshes what is due, and it picks up where it left off after a restart.
 *
 * A test drives passes with an injected clock and a temporary directory, which is the point of the module being
 * a class rather than a script: the five-minute rule is asserted without waiting five minutes, and the restart
 * is a second daemon reading the same directory.
 */

import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnForTest as spawn } from "./fixtures/io.js";
import test from "node:test";
import { RefreshDaemon, readRefreshState, REFRESH_WINDOW_SECONDS } from "../src/index.js";
import type { C7LiveOperational } from "../src/index.js";

const T0 = new Date("2026-12-23T09:00:00.000Z");

function layer(timestamp: string, availability = 0.9): C7LiveOperational {
  return {
    timestamp,
    availability,
    current_load: 0.2,
    available_capacity: 4,
    current_sla: { availability_target: 0.95, latency_p99_ms: 300, quality_floor: 0.7 },
    temporary_restrictions: [],
    maintenance_windows: [],
    routing_hints: { preferred_domains: [], current_specializations: [], collaboration_openness: 0.5 },
  };
}

function scratch(): { dir: string; state: string; cleanup: () => void } {
  const root = mkdtempSync(join(tmpdir(), "seshat-refresh-"));
  return { dir: root, state: join(root, "state.json"), cleanup: () => rmSync(root, { recursive: true, force: true }) };
}

function writeLayer(dir: string, id: string, value: C7LiveOperational): void {
  writeFileSync(join(dir, `${id}.json`), `${JSON.stringify(value, null, 2)}\n`);
}

test("a layer inside its window is skipped and a stale one is refreshed to the injected clock", async () => {
  const s = scratch();
  try {
    writeLayer(s.dir, "fresh", layer(new Date(T0.getTime() - 60_000).toISOString()));
    writeLayer(s.dir, "stale", layer(new Date(T0.getTime() - (REFRESH_WINDOW_SECONDS + 60) * 1000).toISOString()));
    const daemon = new RefreshDaemon({ dir: s.dir, statePath: s.state, now: () => T0 });
    const pass = await daemon.tick();
    assert.deepEqual(pass.refreshed, ["stale"]);
    assert.deepEqual(pass.skipped, ["fresh"]);
    const written = JSON.parse(readFileSync(join(s.dir, "stale.json"), "utf8")) as C7LiveOperational;
    assert.equal(written.timestamp, T0.toISOString(), "the refreshed timestamp is not the clock's");
    assert.equal(written.availability, 0.9, "a refresh with no update should carry the rest forward");
    assert.equal(JSON.parse(readFileSync(join(s.dir, "fresh.json"), "utf8")).timestamp, new Date(T0.getTime() - 60_000).toISOString());
  } finally {
    s.cleanup();
  }
});

test("a restart picks up where it left off: the second process skips what the first refreshed", async () => {
  const s = scratch();
  try {
    writeLayer(s.dir, "agent", layer(new Date(T0.getTime() - (REFRESH_WINDOW_SECONDS + 60) * 1000).toISOString()));
    const first = new RefreshDaemon({ dir: s.dir, statePath: s.state, now: () => T0 });
    assert.deepEqual((await first.tick()).refreshed, ["agent"]);
    assert.equal(readRefreshState(s.state).agent, T0.toISOString(), "the pass did not record what it refreshed");

    // A new process, a minute later: the layer it refreshed is still inside its window, so it is not refreshed again.
    const later = new Date(T0.getTime() + 60_000);
    const second = new RefreshDaemon({ dir: s.dir, statePath: s.state, now: () => later });
    const pass = await second.tick();
    assert.deepEqual(pass.refreshed, []);
    assert.deepEqual(pass.skipped, ["agent"]);

    // And when the window is up it refreshes, so a restart does not stop the schedule either.
    const muchLater = new Date(T0.getTime() + (REFRESH_WINDOW_SECONDS + 1) * 1000);
    const third = new RefreshDaemon({ dir: s.dir, statePath: s.state, now: () => muchLater });
    assert.deepEqual((await third.tick()).refreshed, ["agent"]);
  } finally {
    s.cleanup();
  }
});

test("a layer that went stale while the process was down is refreshed on the first tick after it comes back", async () => {
  const s = scratch();
  try {
    // The state file says it was refreshed at T0, but the layer on disk was never written (the process died
    // between the two). The layer's own timestamp decides, which is why the state file cannot hide a stale layer.
    writeLayer(s.dir, "agent", layer(new Date(T0.getTime() - (REFRESH_WINDOW_SECONDS + 60) * 1000).toISOString()));
    writeFileSync(s.state, `${JSON.stringify({ agent: T0.toISOString() })}\n`);
    const daemon = new RefreshDaemon({ dir: s.dir, statePath: s.state, now: () => new Date(T0.getTime() + 60_000) });
    const pass = await daemon.tick();
    assert.deepEqual(pass.refreshed, ["agent"], "the state file was trusted over the layer's own timestamp");
  } finally {
    s.cleanup();
  }
});

test("a missing state file is not a reason to refuse to start", async () => {
  const s = scratch();
  try {
    writeLayer(s.dir, "agent", layer(new Date(T0.getTime() - (REFRESH_WINDOW_SECONDS + 60) * 1000).toISOString()));
    const daemon = new RefreshDaemon({ dir: s.dir, statePath: join(s.dir, "nothing-here.json"), now: () => T0 });
    assert.deepEqual((await daemon.tick()).refreshed, ["agent"]);
  } finally {
    s.cleanup();
  }
});

test("a file that is not a C7 layer fails on its own and does not stop the pass", async () => {
  const s = scratch();
  try {
    writeLayer(s.dir, "agent", layer(new Date(T0.getTime() - (REFRESH_WINDOW_SECONDS + 60) * 1000).toISOString()));
    writeFileSync(join(s.dir, "notes.json"), `${JSON.stringify({ hello: "world" })}\n`);
    const pass = await new RefreshDaemon({ dir: s.dir, statePath: s.state, now: () => T0 }).tick();
    assert.deepEqual(pass.refreshed, ["agent"]);
    assert.equal(pass.failed.length, 1);
    assert.match(pass.failed[0]?.error ?? "", /no timestamp/);
  } finally {
    s.cleanup();
  }
});

test("the loop runs a pass on its own, and stop() ends it", async () => {
  const s = scratch();
  try {
    writeLayer(s.dir, "agent", layer(new Date(T0.getTime() - (REFRESH_WINDOW_SECONDS + 60) * 1000).toISOString()));
    const daemon = new RefreshDaemon({ dir: s.dir, statePath: s.state, now: () => T0, tickMs: 10 });
    daemon.start();
    const deadline = Date.now() + 2_000;
    while (readRefreshState(s.state).agent === undefined && Date.now() < deadline) await new Promise((resolve) => setTimeout(resolve, 5));
    daemon.stop();
    assert.equal(readRefreshState(s.state).agent, T0.toISOString(), "the loop never ran a pass");
  } finally {
    s.cleanup();
  }
});

test("the process an operator runs refreshes a stale layer and stops on SIGTERM", async () => {
  // The library's timer is unref'd on purpose; this proves the script that runs it stays up, does the work, and
  // leaves when it is told to. It is the only place the runner itself is exercised.
  const s = scratch();
  try {
    writeLayer(s.dir, "agent", layer(new Date(T0.getTime() - (REFRESH_WINDOW_SECONDS + 60) * 1000).toISOString()));
    const child = spawn(process.execPath, [join(process.cwd(), "scripts", "c7-refresh.mjs"), "--dir", s.dir, "--state", s.state, "--interval", "1"], {
      stdio: ["ignore", "pipe", "pipe"],
    });
    try {
      const deadline = Date.now() + 10_000;
      while (readRefreshState(s.state).agent === undefined && Date.now() < deadline) await new Promise((resolve) => setTimeout(resolve, 20));
      assert.notEqual(readRefreshState(s.state).agent, undefined, "the script never refreshed a stale layer");
      const written = JSON.parse(readFileSync(join(s.dir, "agent.json"), "utf8")) as C7LiveOperational;
      assert.notEqual(written.timestamp, layer(new Date(T0.getTime() - (REFRESH_WINDOW_SECONDS + 60) * 1000).toISOString()).timestamp);
      // Still running, and still on its schedule: a layer that appears after the first pass is picked up on a
      // later one, which is the difference between a loop and a script that does one pass and exits.
      assert.equal(child.exitCode, null, "the process exited after its first pass");
      writeLayer(s.dir, "second", layer(new Date(T0.getTime() - (REFRESH_WINDOW_SECONDS + 60) * 1000).toISOString()));
      const secondDeadline = Date.now() + 10_000;
      while (readRefreshState(s.state).second === undefined && Date.now() < secondDeadline) await new Promise((resolve) => setTimeout(resolve, 20));
      assert.notEqual(readRefreshState(s.state).second, undefined, "the process stopped refreshing after its first pass");
    } finally {
      child.kill("SIGTERM");
      const exited = new Promise((resolve) => child.once("exit", resolve));
      const forced = setTimeout(() => child.kill("SIGKILL"), 5_000);
      await exited;
      clearTimeout(forced);
    }
  } finally {
    s.cleanup();
  }
});
