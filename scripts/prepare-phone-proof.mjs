// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * Assemble the phone measurement page into `docs/phone-proof/` so a static host can serve it.
 *
 *   node scripts/prepare-phone-proof.mjs
 *
 * The page runs a real proof in the phone's browser, so it needs the proof system's browser build, the witness
 * generator, the circuit artifact and the reference string beside it. None of that can be fetched from a package
 * registry or a vendor's CDN at run time: the reference string is the thing this repository pins by digest, and a
 * proof against bytes from somewhere else proves nothing. So they are copied here, from `zk/node_modules` and
 * `zk/crs`, and the copies are what a static host serves.
 *
 * It writes only into `docs/phone-proof/vendor`, `docs/phone-proof/crs` and `docs/phone-proof/artifacts`, and it
 * prints the size of what it wrote so a reviewer can see what is being committed.
 */

import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const repo = resolve(fileURLToPath(new URL("..", import.meta.url)));
const out = join(repo, "docs", "phone-proof");

/** What the page imports, and where each package's browser entry lives. */
const VENDOR = [
  ["@aztec/bb.js", join("zk", "node_modules", "@aztec", "bb.js", "dest", "browser")],
  ["@noir-lang/noir_js", join("zk", "node_modules", "@noir-lang", "noir_js", "lib")],
  ["@noir-lang/acvm_js", join("zk", "node_modules", "@noir-lang", "acvm_js", "web")],
  ["@noir-lang/noirc_abi", join("zk", "node_modules", "@noir-lang", "noirc_abi", "web")],
  ["idb-keyval", join("zk", "node_modules", "idb-keyval", "dist")],
  ["msgpackr", join("zk", "node_modules", "msgpackr")],
  ["comlink", join("zk", "node_modules", "comlink", "dist", "esm")],
  ["pako", join("zk", "node_modules", "pako", "dist")],
];

for (const [name, from] of VENDOR) {
  const source = join(repo, from);
  if (!existsSync(source)) {
    process.stderr.write(`missing ${from}: run \`npm ci\` in zk/ first\n`);
    process.exit(1);
  }
  const target = join(out, "vendor", name);
  rmSync(target, { recursive: true, force: true });
  mkdirSync(target, { recursive: true });
  cpSync(source, target, { recursive: true });
}

for (const [from, to] of [
  [join("zk", "crs"), join(out, "crs")],
  [join("zk", "artifacts"), join(out, "artifacts")],
]) {
  const target = join(out, to.replace(`${out}/`, ""));
  rmSync(target, { recursive: true, force: true });
  cpSync(join(repo, from), target, { recursive: true });
}

/**
 * A module worker resolves a bare specifier against nothing: an import map belongs to a document, and the proof
 * system starts its wasm in a module worker. So every bare specifier in the copied tree is rewritten to a relative
 * path inside \`vendor/\`, which is what the browser can resolve from inside the worker.
 */
const SPECIFIERS = new Map([
  ["@aztec/bb.js", "vendor/@aztec/bb.js/index.js"],
  ["@noir-lang/noir_js", "vendor/@noir-lang/noir_js/index.mjs"],
  ["@noir-lang/acvm_js", "vendor/@noir-lang/acvm_js/acvm_js.js"],
  ["@noir-lang/noirc_abi", "vendor/@noir-lang/noirc_abi/noirc_abi_wasm.js"],
  ["idb-keyval", "vendor/idb-keyval/index.js"],
  ["pako", "vendor/pako/pako.esm.mjs"],
  ["comlink", "vendor/comlink/comlink.mjs"],
  ["msgpackr", "vendor/msgpackr/index.js"],
]);

let rewritten = 0;

for (const file of walk(join(out, "vendor"))) {
  if (!file.endsWith(".js") && !file.endsWith(".mjs")) continue;
  const before = readFileSync(file, "utf8");
  const after = before.replace(
    /(\bfrom\s*|\bimport\s*\(\s*)(["'])([^"'./][^"']*)\2/g,
    (match, lead, quote, name) => {
      const target = SPECIFIERS.get(name);
      if (target === undefined) return match;
      let rel = relative(dirname(file), join(out, target)).split(sep).join("/");
      if (!rel.startsWith(".")) rel = `./${rel}`;
      rewritten += 1;
      return `${lead}${quote}${rel}${quote}`;
    },
  );
  if (after !== before) writeFileSync(file, after);
}

/** Every file under a directory, recursively. */
function* walk(directory) {
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const child = join(directory, entry.name);
    if (entry.isDirectory()) yield* walk(child);
    else yield child;
  }
}

/** Bytes under a directory, for the report. */
function sizeOf(path) {
  let total = 0;
  for (const entry of readdirSync(path, { withFileTypes: true })) {
    const child = join(path, entry.name);
    total += entry.isDirectory() ? sizeOf(child) : statSync(child).size;
  }
  return total;
}

process.stdout.write(`rewrote ${rewritten} bare specifier(s) to relative paths\n`);
process.stdout.write(`wrote ${out}\n`);
for (const part of ["vendor", "crs", "artifacts"]) {
  const bytes = sizeOf(join(out, part));
  process.stdout.write(`  ${part.padEnd(10)} ${(bytes / 1024 / 1024).toFixed(1)} MB\n`);
}
