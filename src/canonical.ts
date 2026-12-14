// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

import { createHash } from "node:crypto";

/**
 * Canonical JSON, following RFC 8785 (JSON Canonicalization Scheme) for the value
 * domain a passport may contain: null, booleans, finite numbers, strings, arrays and
 * objects.
 *
 * Rules applied here:
 *   - object keys sorted by UTF-16 code unit order (RFC 8785 §3.2.3)
 *   - no insignificant whitespace
 *   - strings escaped by JSON.stringify, which matches RFC 8785 for every string we accept
 *   - numbers serialized by JSON.stringify, which is the ECMAScript Number::toString
 *     that RFC 8785 mandates
 *
 * Deliberately rejected, because canonicalizing them is ambiguous: undefined, NaN,
 * Infinity, functions, symbols, BigInt, Date objects (callers pass ISO strings).
 */
export function canonicalize(value: unknown): string {
  const out = canonicalPart(value, "$", 0);
  return out;
}

/**
 * How deep a canonicalised value may nest. Real credentials are a handful of levels deep; the
 * recursion below used the call stack, so a payload 5000 deep was a crash primitive
 * (SECURITY-REVIEW-FUZZ 1). Past this the value is refused with a TypeError that names the limit.
 */
export const MAX_CANONICAL_DEPTH = 128;

function canonicalPart(value: unknown, path: string, depth: number): string {
  if (depth > MAX_CANONICAL_DEPTH) {
    throw new TypeError(`canonicalize: nesting deeper than ${MAX_CANONICAL_DEPTH} levels at ${path.slice(0, 40)}...`);
  }
  if (value === null) return "null";

  switch (typeof value) {
    case "boolean":
      return value ? "true" : "false";

    case "number": {
      if (!Number.isFinite(value)) {
        throw new TypeError(`canonicalize: non-finite number at ${path}`);
      }
      return JSON.stringify(value);
    }

    case "string":
      return JSON.stringify(value);

    case "object": {
      if (Array.isArray(value)) {
        const parts = value.map((item, i) => canonicalPart(item, `${path}[${i}]`, depth + 1));
        return `[${parts.join(",")}]`;
      }
      if (Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null) {
        throw new TypeError(`canonicalize: non-plain object at ${path}`);
      }
      const record = value as Record<string, unknown>;
      const keys = Object.keys(record)
        .filter((k) => record[k] !== undefined)
        .sort();
      const parts = keys.map((k) => `${JSON.stringify(k)}:${canonicalPart(record[k], `${path}.${k}`, depth + 1)}`);
      return `{${parts.join(",")}}`;
    }

    default:
      throw new TypeError(`canonicalize: unsupported ${typeof value} at ${path}`);
  }
}

/** SHA3-256 of the UTF-8 encoding of `text`, as lowercase hex. */
export function sha3_256Hex(text: string): string {
  return createHash("sha3-256").update(text, "utf8").digest("hex");
}

/** SHA-256 as lowercase hex. Used for credential-status identifiers. */
export function sha256Hex(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

/** Canonical JSON of a value plus its SHA3-256 digest. */
export function hashOf(value: unknown): string {
  return sha3_256Hex(canonicalize(value));
}

/**
 * The first member name that appears twice in one object of this JSON text, or null.
 *
 * RFC 8785 forbids duplicate member names, and `JSON.parse` quietly keeps the last one, so two
 * parsers can read two different credentials from the same signed bytes (SECURITY-REVIEW-FUZZ 5).
 * Only call this on text `JSON.parse` has already accepted: it assumes the text is well formed.
 * It is iterative, so depth costs nothing here.
 */
export function duplicateMemberName(text: string): string | null {
  const stack: ({ keys: Set<string>; expectKey: boolean } | null)[] = [];
  let i = 0;
  while (i < text.length) {
    const c = text[i] as string;
    if (c === '"') {
      let j = i + 1;
      while (text[j] !== '"') j += text[j] === "\\" ? 2 : 1;
      const token = text.slice(i, j + 1);
      const top = stack[stack.length - 1];
      if (top && top.expectKey) {
        const name = JSON.parse(token) as string;
        if (top.keys.has(name)) return name;
        top.keys.add(name);
        top.expectKey = false;
      }
      i = j + 1;
      continue;
    }
    if (c === "{") stack.push({ keys: new Set(), expectKey: true });
    else if (c === "[") stack.push(null);
    else if (c === "}" || c === "]") stack.pop();
    else if (c === ",") {
      const top = stack[stack.length - 1];
      if (top) top.expectKey = true;
    }
    i += 1;
  }
  return null;
}
