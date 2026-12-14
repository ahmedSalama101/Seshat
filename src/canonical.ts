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
  const out = canonicalPart(value, "$");
  return out;
}

function canonicalPart(value: unknown, path: string): string {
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
        const parts = value.map((item, i) => canonicalPart(item, `${path}[${i}]`));
        return `[${parts.join(",")}]`;
      }
      if (Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null) {
        throw new TypeError(`canonicalize: non-plain object at ${path}`);
      }
      const record = value as Record<string, unknown>;
      const keys = Object.keys(record)
        .filter((k) => record[k] !== undefined)
        .sort();
      const parts = keys.map((k) => `${JSON.stringify(k)}:${canonicalPart(record[k], `${path}.${k}`)}`);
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
