// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The rule, guarded against the edit that would break it.
 *
 * `findKey` takes the instant a key must have been current at, and it is required, so the compiler
 * catches a caller that passes nothing. What the compiler cannot catch is a caller that passes the
 * current instant where the credential's own `iat` belongs: that compiles, and it silently refuses
 * every credential a rotated key ever signed.
 *
 * So this reads the source and holds the rule where a test can see it. The three sites below are
 * the ones that legitimately judge at the current instant, because they authorise something new
 * rather than describe something old; anything else must derive its instant from a credential.
 */

import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";

/** Sites that are new authorisations, so the current instant is the right one. */
const JUDGED_NOW = new Set([
  "src/registration.ts: a proof of possession authorises a registration now",
  "src/registration.ts: a successor key must be current now",
  // A credential with no readable iat has no instant of its own; it fails validity-window anyway,
  // and resolving its key at the wall clock is the strict reading rather than a lenient one.
  "src/verify.ts: a credential with no readable iat has no instant of its own",
]);

test("every findKey call takes an instant, and only a new authorisation takes the current one", () => {
  const dir = join(process.cwd(), "src");
  const offenders: string[] = [];
  let calls = 0;
  for (const file of readdirSync(dir).filter((name) => name.endsWith(".ts"))) {
    const lines = readFileSync(join(dir, file), "utf8").split("\n");
    for (const [index, line] of lines.entries()) {
      if (!line.includes("findKey(") || line.includes("export function findKey")) continue;
      calls += 1;
      const where = `src/${file}:${index + 1}`;
      // A call with two arguments leaves the instant to a default, which is the bug this rule
      // exists to prevent.
      const args = line.slice(line.indexOf("findKey(") + "findKey(".length);
      if (!args.includes("{ at")) {
        offenders.push(`${where} passes no instant: ${line.trim()}`);
        continue;
      }
      if (args.includes("new Date()")) {
        const allowed = [...JUDGED_NOW].some((entry) => entry.startsWith(`src/${file}:`));
        if (!allowed) offenders.push(`${where} judges at the wall clock: ${line.trim()}`);
      }
    }
  }
  assert.ok(calls >= 11, `expected the call sites to be found, saw ${calls}`);
  assert.deepEqual(offenders, [], `a retirement decision must be judged at the credential's own instant:\n${offenders.join("\n")}`);
});
