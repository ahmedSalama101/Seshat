// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * What a file is still holding open once its tests are done, named instead of waited out.
 *
 * The rule this exists for: a test that opens a server, a socket or a timer closes it in `finally` or in
 * an `after` hook, not after the assertions. A file that leaves one open keeps its own event loop alive,
 * so the runner waits out the whole per-test timeout, kills the file, and reports the file rather than
 * the failure - which is how a real failure stayed hidden behind "test timed out after 45000ms" for four
 * runs, a different file each time.
 *
 * Load it into the child: `node --import ./scripts/handle-guard.mjs --test ...`.
 *
 * It hooks `after()` from `node:test` rather than starting a timer. A timer was the first version and it
 * was wrong: it fired three seconds after load, so every file whose tests take longer than three seconds
 * was killed mid-run and reported as a leak. `after()` runs when this file's tests have finished, pass or
 * fail, which is the only moment the question means anything.
 */

import { after } from "node:test";

const settleMs = Number(process.env.SESHAT_HANDLE_GUARD_MS ?? 1000);

/**
 * Armed when this file's tests are done, and only fires if something else is keeping the process alive.
 *
 * An unref'd timer does not hold the event loop open by itself. So a file that closes what it opened
 * drains, exits, and the timer never runs; a file that left a server listening stays alive and the timer
 * fires. It is armed in `after()` rather than at import so it cannot fire during the tests, and it does
 * not check inside `after()` itself: this hook is registered before the file's own hooks, so a file that
 * closes in a file-level `test.after` would be reported as a leak - which is exactly what happened on
 * security-review-privacy-dos.test.js, a file that closes nine servers in its own `after` and exits
 * cleanly in four seconds.
 */
after(() => {
  const timer = setTimeout(() => {
    const pipes = new Set([process.stdout, process.stderr, process.stdin]);
    const handles = (process._getActiveHandles?.() ?? []).filter((handle) => {
      if (pipes.has(handle)) return false;
      const name = handle?.constructor?.name;
      if (name === "Socket" && typeof handle.remotePort !== "number" && typeof handle.localPort !== "number") return false;
      return true;
    });
    const requests = process._getActiveRequests?.() ?? [];
    if (handles.length === 0 && requests.length === 0) return;
    const counts = {};
    for (const handle of handles) {
      const name = handle?.constructor?.name ?? typeof handle;
      counts[name] = (counts[name] ?? 0) + 1;
    }
    process.stderr.write(`handle-guard: still open after its tests: ${JSON.stringify(counts)} requests=${requests.length}\n`);
    for (const handle of handles) {
      if (handle?.constructor?.name === "Server" && typeof handle.address === "function") {
        const address = handle.address();
        process.stderr.write(`handle-guard: server listening on ${typeof address === "object" && address ? `${address.address}:${address.port}` : String(address)}\n`);
      }
    }
    process.exit(1);
  }, settleMs);
  timer.unref();
});
