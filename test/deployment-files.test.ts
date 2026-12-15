// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The container files cannot be run here - there is no docker in this environment - so what a test
 * can do is check the things that make them wrong in a way nobody would notice until a build fails
 * or a healthcheck never passes.
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";

const read = (name: string): string => readFileSync(join(process.cwd(), name), "utf8");

test("the Dockerfile copies every directory the build compiles", () => {
  const tsconfig = JSON.parse(read("tsconfig.json")) as { include: string[] };
  const dockerfile = read("Dockerfile");
  // `src/**/*.ts` is satisfied by `COPY src ./src`; the same has to hold for every other root the
  // compiler is told about, or the build stage fails on an import it cannot resolve.
  const roots = [...new Set(tsconfig.include.map((entry) => entry.split("/")[0]))];
  const missing = roots.filter((root) => !new RegExp(`^COPY ${root} `, "m").test(dockerfile));
  assert.deepEqual(missing, [], `the build stage does not copy ${missing.join(", ")}, which tsconfig compiles`);
});

test("the compose healthcheck can trust the certificate it is mounted", () => {
  const compose = read("docker-compose.yml");
  // The probe fetches https://127.0.0.1:8443/ready. Node refuses a certificate it does not trust,
  // so a private CA makes the healthcheck fail for ever unless the CA is in the trust store.
  assert.match(compose, /https:\/\/127\.0\.0\.1:8443\/ready/, "the probe is over TLS");
  assert.match(compose, /NODE_EXTRA_CA_CERTS:\s*\/tls\/fullchain\.pem/, "and the mounted CA is trusted");
});
