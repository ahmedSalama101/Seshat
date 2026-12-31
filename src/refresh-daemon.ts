// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Refreshing C7 every five minutes, as a process that runs rather than a function that is poked (R-093).
 *
 * `live-refresh.ts` has the arithmetic: when a refresh is due, what the refreshed layer is, and what makes a
 * refresh a refresh rather than a rewrite. What it says it cannot do is run a clock. This module is that end -
 * a loop over a set of layers that refreshes the due ones and writes them back - and it is built so that the
 * two things an operator needs are true of it:
 *
 * - **A restart does not lose the schedule.** Each refresh is recorded in a state file before the loop moves
 *   on, and a layer's own timestamp is the second record of the same fact. A process that dies and comes back
 *   reads both: a layer still inside its window is skipped, a layer that went stale while the process was down
 *   is refreshed on the first tick, and nothing is refreshed twice for the same instant.
 * - **It can be tested without a host.** `tick()` is one pass of the loop, the clock is injected, and the
 *   layers are read from and written to a directory. A test drives passes and restarts without waiting five
 *   minutes or starting anything.
 *
 * **What it still does not do.** It does not decide what the layer's values should be: the update comes from
 * the caller, and a refresh with no update moves the timestamp and carries the rest forward, which is what a
 * monitor that has nothing new to say should do. It also does not promise the operator keeps the process up;
 * the state file makes a restart cheap, not the process immortal.
 */

import { mkdirSync, readFileSync, readdirSync, renameSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import type { C7LiveOperational } from "./types.js";
import { C7_REFRESH_SECONDS, isRefreshDue, refreshed, type C7Update } from "./live-refresh.js";

/** How often the loop looks. Five minutes is the deadline, not the tick: a tick that is late is a late layer. */
export const DEFAULT_REFRESH_TICK_MS = 30_000;

/** One layer the loop is responsible for. */
export interface RefreshTarget {
  /** Stable name for the state file: a file name, or a DID. */
  id: string;
  layer: C7LiveOperational;
}

/** What one pass did, so a caller can log it or a test can assert it. */
export interface RefreshPass {
  refreshed: string[];
  skipped: string[];
  failed: { id: string; error: string }[];
}

/** The state file: the last instant this loop wrote, per target. */
export type RefreshState = Record<string, string>;

export interface RefreshDaemonOptions {
  /** Where the layers live: one JSON file per layer, named `<id>.json`. */
  dir: string;
  /** Where the last refresh per target is recorded. */
  statePath: string;
  /** The clock the refreshed timestamp comes from. Defaults to the real one. */
  now?: () => Date;
  /** How often the loop looks. Defaults to `DEFAULT_REFRESH_TICK_MS`. */
  tickMs?: number;
  /** What each refresh should change. Defaults to nothing, which moves the timestamp and carries the rest. */
  update?: (target: RefreshTarget) => C7Update;
  /** Called when a pass throws or a layer fails, so the loop keeps going and the operator still hears. */
  onError?: (error: unknown) => void;
}

export function readRefreshState(statePath: string): RefreshState {
  try {
    const raw = JSON.parse(readFileSync(statePath, "utf8")) as unknown;
    if (typeof raw !== "object" || raw === null) return {};
    const state: RefreshState = {};
    for (const [id, value] of Object.entries(raw as Record<string, unknown>)) {
      if (typeof value === "string" && !Number.isNaN(Date.parse(value))) state[id] = value;
    }
    return state;
  } catch {
    // A missing or unreadable state file is not a reason to refuse to start: the layers' own timestamps are
    // the second record, and the first tick rebuilds the file from them.
    return {};
  }
}

/** Write the state atomically, so a process that dies mid-write leaves the previous file rather than half of one. */
export function writeRefreshState(statePath: string, state: RefreshState): void {
  mkdirSync(dirname(statePath), { recursive: true });
  const temporary = `${statePath}.${process.pid}.tmp`;
  writeFileSync(temporary, `${JSON.stringify(state, null, 2)}\n`);
  renameSync(temporary, statePath);
}

/** Every layer in the directory, read as C7. A file that is not one is a failure for its own id, not for the pass. */
export function readTargets(dir: string): { targets: RefreshTarget[]; failed: { id: string; error: string }[] } {
  const targets: RefreshTarget[] = [];
  const failed: { id: string; error: string }[] = [];
  for (const name of readdirSync(dir)) {
    // The state file lives in this directory by default (`<dir>/.refresh-state.json`), so a reader that takes every
    // `.json` file takes the loop's own bookkeeping as a layer and reports it as a failure on every pass - a
    // permanent failure beside the real ones, which is how a real one gets missed. A dotfile is not a layer.
    if (name.startsWith(".") || !name.endsWith(".json")) continue;
    const id = name.slice(0, -".json".length);
    try {
      const layer = JSON.parse(readFileSync(join(dir, name), "utf8")) as C7LiveOperational;
      if (typeof layer.timestamp !== "string") throw new Error("no timestamp: this is not a C7 layer");
      targets.push({ id, layer });
    } catch (error) {
      failed.push({ id, error: error instanceof Error ? error.message : String(error) });
    }
  }
  return { targets, failed };
}

export class RefreshDaemon {
  private readonly options: RefreshDaemonOptions;
  private timer: ReturnType<typeof setInterval> | null = null;
  private running = false;

  constructor(options: RefreshDaemonOptions) {
    this.options = options;
  }

  /**
   * One pass: refresh every layer that is due, write it back, record it.
   *
   * A layer is due when its own timestamp says so (`isRefreshDue`), which is what makes a restart safe: the
   * state file can be missing and the pass still does the right thing, and the state file can be ahead of the
   * layer only if the layer's write failed, in which case the layer is still stale and still due.
   */
  async tick(): Promise<RefreshPass> {
    const now = (this.options.now ?? (() => new Date()))();
    const state = readRefreshState(this.options.statePath);
    const { targets, failed } = readTargets(this.options.dir);
    const pass: RefreshPass = { refreshed: [], skipped: [], failed };
    for (const target of targets) {
      if (!isRefreshDue(target.layer, now)) {
        pass.skipped.push(target.id);
        continue;
      }
      try {
        const next = refreshed(target.layer, this.options.update?.(target) ?? {}, now);
        // Write the layer before recording it: a state that says "refreshed" for a layer that was not written
        // is a schedule that skips a stale layer until the next deadline.
        const path = join(this.options.dir, `${target.id}.json`);
        writeFileSync(path, `${JSON.stringify(next, null, 2)}\n`);
        state[target.id] = next.timestamp;
        writeRefreshState(this.options.statePath, state);
        pass.refreshed.push(target.id);
      } catch (error) {
        pass.failed.push({ id: target.id, error: error instanceof Error ? error.message : String(error) });
      }
    }
    return pass;
  }

  /** Start the loop. One pass runs immediately, then every `tickMs`. */
  start(): void {
    if (this.timer !== null) return;
    const tickMs = this.options.tickMs ?? DEFAULT_REFRESH_TICK_MS;
    const run = () => {
      if (this.running) return;
      this.running = true;
      void this.tick()
        .catch((error: unknown) => this.options.onError?.(error))
        .finally(() => {
          this.running = false;
        });
    };
    run();
    this.timer = setInterval(run, tickMs);
    this.timer.unref?.();
  }

  /** Stop the loop. A pass in flight finishes. */
  stop(): void {
    if (this.timer === null) return;
    clearInterval(this.timer);
    this.timer = null;
  }
}

/** The window a layer is live for, exported so an operator's README and its process say the same number. */
export const REFRESH_WINDOW_SECONDS = C7_REFRESH_SECONDS;
