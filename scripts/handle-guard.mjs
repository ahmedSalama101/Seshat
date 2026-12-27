// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * What a file is still holding open, named instead of waited out.
 *
 * The rule this exists for: a test that opens a server, a socket or a timer closes it in `finally` or in
 * an `after` hook, not after the assertions. A file that leaves one open keeps its own event loop alive,
 * so the runner waits out the whole per-test timeout, kills the file, and reports the file rather than
 * the failure - which is how a real failure stayed hidden behind "test timed out after 45000ms" for
 * four runs, a different file each time.
 *
 * Load it into the child: `node --import ./scripts/handle-guard.mjs --test ...`. It waits
 * `SESHAT_HANDLE_GUARD_MS` (3000 by default) and, if the process is still alive, prints what is open and
 * exits non-zero. A file whose handles are closed exits before the timer fires, so the guard costs a
 * passing run nothing.
 */

const after = Number(process.env.SESHAT_HANDLE_GUARD_MS ?? 3000);
const timer = setTimeout(() => {
  const handles = process._getActiveHandles?.() ?? [];
  const requests = process._getActiveRequests?.() ?? [];
  if (handles.length === 0 && requests.length === 0) return;
  const counts = {};
  for (const handle of handles) {
    const name = handle?.constructor?.name ?? typeof handle;
    counts[name] = (counts[name] ?? 0) + 1;
  }
  process.stderr.write(`handle-guard: still open ${after}ms after load: ${JSON.stringify(counts)} requests=${requests.length}\n`);
  for (const handle of handles) {
    if (handle?.constructor?.name === "Socket" && typeof handle.remotePort === "number") {
      process.stderr.write(`handle-guard: socket local=${String(handle.localPort)} remote=${String(handle.remotePort)} destroyed=${String(handle.destroyed)}\n`);
    }
    if (handle?.constructor?.name === "Server" && typeof handle.address === "function") {
      const address = handle.address();
      process.stderr.write(`handle-guard: server listening on ${typeof address === "object" && address ? `${address.address}:${address.port}` : String(address)} connections=${String(handle.connections)}\n`);
    }
  }
  process.exit(1);
}, after);
timer.unref();
