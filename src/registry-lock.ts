// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

import { createHash, randomUUID, timingSafeEqual } from "node:crypto";
import { closeSync, existsSync, openSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { resolve, join } from "node:path";
import { PassportError } from "./issue.js";

/** How old a lock file has to be before this store treats it as abandoned. */
export const STALE_LOCK_MS = 30_000;

/**
 * Take the directory's write lock for the length of `body`, or refuse.
 *
 * One rule, used by every writer and by the backup. It waits up to five seconds for a holder to
 * finish, takes over a lock older than `STALE_LOCK_MS` (a process that died holding it would
 * otherwise freeze the directory for ever), and refuses by name when neither works.
 *
 * The backup uses it because a copy taken while a write is landing is not a snapshot of any moment:
 * the JSON store is one file replaced by rename, but a SQLite store is three (`registry.sqlite` and
 * its WAL and shared-memory files) and copying those at three instants can describe a database that
 * never existed (eleventh pass).
 */
export function withRegistryDirectoryLock<T>(dir: string, body: () => T, waitMs = 5000): T {
  const lock = join(dir, "registry.lock");
  const deadline = Date.now() + waitMs;
  let handle: number | null = null;
  /**
   * Wait for a held lock by sleeping, not by spinning.
   *
   * The loop used to retry `openSync` with nothing between attempts: a writer waiting on a busy
   * directory burned a whole core for up to five seconds, and under a parallel test suite that is
   * CPU taken from every other file. Two files timing out at 120 s in one session, in unrelated
   * files, is what that looks like from outside. The sleep is synchronous because the whole API is
   * - `Atomics.wait` on a shared cell is the one portable way to block without a callback.
   */
  const sleep = (ms: number): void => {
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
  };
  let waitedMs = 0;
  while (handle === null) {
    try {
      handle = openSync(lock, "wx");
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
      // A process that died holding the lock leaves the file behind, and every write to this
      // directory then fails for ever. A lock older than the stale threshold is removed: a write
      // that takes longer than that is not one this store supports, and the alternative is a
      // registry that can never be written to again.
      let stale = false;
      try {
        stale = Date.now() - statSync(lock).mtimeMs > STALE_LOCK_MS;
      } catch {
        stale = false;
      }
      if (stale) {
        rmSync(lock, { force: true });
        continue;
      }
      if (waitMs === 0) throw new PassportError(`${dir} holds a registry lock: another process is writing to this registry directory`);
      if (Date.now() > deadline) {
        throw new PassportError(
          `${lock} has been held for 5s: another process is writing to this registry directory`,
        );
      }
      // Back off, and back off further the longer the wait: a burst of writers arriving together
      // should not each wake on the same millisecond and collide again.
      waitedMs += 2;
      sleep(Math.min(50, 2 + Math.floor(waitedMs / 100)));
    }
  }
  try {
    return body();
  } finally {
    closeSync(handle);
    rmSync(lock, { force: true });
  }
}

/**
 * A file a running registry holds for its whole life.
 *
 * The store's own lock is only held during a write, so an idle registry looks exactly like a stopped
 * one on disk. A restore under a running registry leaves it answering from a mix of the old state in
 * memory and the new state on the filesystem, and this file is what lets the restore refuse instead
 * of hoping (SECURITY-REVIEW-OPS 6).
 */
export const REGISTRY_SERVE_LOCK = "registry.serve.lock";

/**
 * Who holds this directory's serve lock, and whether that process is still running.
 *
 * One rule, two callers: a registry starting and a restore about to overwrite. The same file used to
 * be authoritative to one and advisory to the other - restore refused any lock at all and read the
 * file only to quote the pid, while a registry tested liveness and took a stale lock over - so a lock
 * naming a process that cannot exist refused the documented way back from a crash while a registry
 * started on the same directory without complaint (tenth pass).
 */
export function readServeLock(dir: string): { pid: number; alive: boolean } | null {
  const file = join(dir, REGISTRY_SERVE_LOCK);
  if (!existsSync(file)) return null;
  let pid = 0;
  try {
    pid = Number(readFileSync(file, "utf8").trim().split(":")[0]);
  } catch {
    pid = 0;
  }
  const alive =
    pid > 0 &&
    (() => {
      try {
        process.kill(pid, 0);
        return true;
      } catch (error) {
        // EPERM is "the process exists and belongs to somebody else", not "there is no process":
        // reading it as dead lets a registry take over a lock a live process of another user holds,
        // which is two writers on one store (SECURITY-REVIEW-2 F6).
        return (error as NodeJS.ErrnoException).code === "EPERM";
      }
    })();
  return { pid, alive };
}

export interface RegistryServeLock {
  assertHeld(dir: string): void;
  release(): void;
}

/** Serving, latching, and promotion take the same exclusive lifetime lock. */
/**
 * Compare two lock tokens without leaking where they differ.
 *
 * A lock token is a capability: whoever holds it may serve, write and promote in this directory. Comparing with `===`
 * returns as soon as two bytes differ, which is a timing signal on a value that decides who owns the registry. Hashing
 * first is what makes the comparison fixed-length, because `timingSafeEqual` refuses buffers of different lengths and
 * the length of a token is not the secret - the same shape the admin token uses.
 */
function sameToken(presented: string, expected: string): boolean {
  return timingSafeEqual(
    createHash("sha256").update(presented).digest(),
    createHash("sha256").update(expected).digest(),
  );
}

export function acquireRegistryServeLock(dir: string): RegistryServeLock {
  const path = join(dir, REGISTRY_SERVE_LOCK);
  const directory = resolve(dir);
  const token = `${process.pid}:${randomUUID()}\n`;
  // Serialize stale-lock recovery with other new acquisitions. Writes use exclusive creation
  // and a failed write never grants permission to serve or promote.
  withRegistryDirectoryLock(dir, () => {
    const held = readServeLock(dir);
    if (held?.alive) {
      throw new PassportError(`${dir} is already being served by process ${held.pid}: stop it before using this registry directory`);
    }
    if (held !== null) rmSync(path, { force: true });
    writeFileSync(path, token, { mode: 0o600, flag: "wx" });
  }, 0);
  const owns = (): boolean => {
    try { return sameToken(readFileSync(path, "utf8"), token); } catch { return false; }
  };
  return {
    assertHeld(dir) {
      if (resolve(dir) !== directory || !owns()) throw new PassportError("the registry directory lock is no longer held");
    },
    release() {
      if (owns()) rmSync(path, { force: true });
    },
  };
}
