// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The core package does not depend on the ZK package, and this test is what keeps that true.
 *
 * `zk/` carries a proof system, 4.1 MB of reference string and a circuit compiler. An implementer who
 * verifies passports without ZK claims must inherit none of it, so the separation is a property of the
 * repository rather than a note in a README: the core's dependencies do not name it, no source file
 * imports it, and the package is not a workspace of the core's `package.json`.
 */

import assert from "node:assert/strict";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";

const root = new URL("../..", import.meta.url).pathname;

function sourceFiles(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) out.push(...sourceFiles(path));
    else if (name.endsWith(".ts")) out.push(path);
  }
  return out;
}

test("the core package names no ZK dependency", () => {
  const manifest = JSON.parse(readFileSync(join(root, "package.json"), "utf8")) as {
    dependencies?: Record<string, string>;
    devDependencies?: Record<string, string>;
    optionalDependencies?: Record<string, string>;
    workspaces?: unknown;
  };
  const named = [
    ...Object.keys(manifest.dependencies ?? {}),
    ...Object.keys(manifest.devDependencies ?? {}),
    ...Object.keys(manifest.optionalDependencies ?? {}),
  ];
  for (const name of named) {
    assert.ok(!/@aztec|@noir-lang|seshat\/zk/.test(name), `the core depends on ${name}`);
  }
  assert.equal(manifest.workspaces, undefined, "the core declares workspaces, which would install the ZK package with it");
});

test("no core source imports the ZK package or its libraries", () => {
  const offenders: string[] = [];
  for (const file of sourceFiles(join(root, "src"))) {
    const text = readFileSync(file, "utf8");
    for (const pattern of [/@seshat\/zk/, /from "\.\.\/zk\//, /@aztec\//, /@noir-lang\//]) {
      if (pattern.test(text)) offenders.push(`${file.replace(root, "")} matches ${pattern}`);
    }
  }
  assert.deepEqual(offenders, [], `the core reaches into the ZK package:\n${offenders.join("\n")}`);
});

test("the ZK package is a package of its own", () => {
  const manifest = JSON.parse(readFileSync(join(root, "zk", "package.json"), "utf8")) as {
    name: string;
    dependencies?: Record<string, string>;
  };
  assert.equal(manifest.name, "@seshat/zk");
  assert.ok(manifest.dependencies?.["@aztec/bb.js"], "the ZK package does not name the proof system it uses");
});
