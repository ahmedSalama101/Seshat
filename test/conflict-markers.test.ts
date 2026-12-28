// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * No tracked file carries a merge-conflict marker.
 *
 * Five `<<<<<<<`/`>>>>>>>` lines sat in `README.md` on main for hours, from a branch that resolved a
 * conflict badly and was squash-merged. Nothing caught them: the test-count check compares a number, and
 * the markers were outside anything the suite reads. They are visible to a reader and invisible to every
 * other check, which is exactly the kind of defect a test should hold.
 *
 * Only the two unambiguous markers are refused - `<<<<<<<` and `>>>>>>>` at the start of a line. A bare
 * `=======` is a markdown underline as often as it is a conflict, and a check that fires on prose is a
 * check somebody turns off.
 */

import assert from "node:assert/strict";
import { execFileSyncForTest as execFileSync } from "./fixtures/io.js";
import { readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";

const ROOT = join(import.meta.dirname, "..", "..");
const MARKER = /^(<{7}|>{7})( |$)/m;

/** Every file git tracks, so a new one is covered without being added to a list. */
function trackedFiles(): string[] {
  const output = execFileSync("git", ["ls-files", "-z"], { cwd: ROOT, encoding: "utf8", maxBuffer: 32 * 1024 * 1024 });
  return output.split("\0").filter((entry) => entry.length > 0);
}

test("no tracked file contains a merge-conflict marker", () => {
  const offenders: string[] = [];
  for (const file of trackedFiles()) {
    const path = join(ROOT, file);
    let stats;
    try {
      stats = statSync(path);
    } catch {
      // A tracked file that is not in the working tree (a sparse checkout, a deleted-but-staged path) is
      // not this check's business: `git ls-files` lists what is in the index, not what is on disk.
      continue;
    }
    // Binary files are skipped by extension rather than by sniffing: a marker inside a PNG is not a
    // conflict, and decoding every binary to look for one is a cost with no finding at the end of it.
    if (!stats.isFile() || /\.(png|jpg|jpeg|gif|webp|ico|pdf|zip|gz|woff2?|ttf|otf|mp4|webm|mp3|wav|sqlite|bin|wasm)$/i.test(file)) {
      continue;
    }
    let text: string;
    try {
      text = readFileSync(path, "utf8");
    } catch {
      continue;
    }
    if (MARKER.test(text)) offenders.push(file);
  }
  assert.deepEqual(offenders, [], `these files carry a conflict marker: ${offenders.join(", ")}`);
});
