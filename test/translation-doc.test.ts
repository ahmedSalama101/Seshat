// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The translation document is the thing a partner implements against, so it has to name every path the
 * readers actually use. A path added to the code without a line in the document would leave a partner
 * reading a specification that is quietly incomplete, and the failure would land on them.
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { PARTNER_PATHS, PARTNERS } from "../src/index.js";

const document = readFileSync(new URL("../../docs/TRANSLATION.md", import.meta.url), "utf8");

test("every path the readers use is named in the translation document", () => {
  const missing: string[] = [];
  for (const [record, lists] of Object.entries(PARTNER_PATHS)) {
    for (const path of [...lists.mapped, ...lists.unmapped]) {
      // Backticked, so a short path like `id` is not satisfied by a word that happens to contain it.
      if (!document.includes("`" + path + "`")) missing.push(`${record}: ${path}`);
    }
  }
  assert.deepEqual(missing, [], `the document does not name these paths:\n${missing.join("\n")}`);
});

test("the document names every partner and every one of the five things", () => {
  for (const partner of PARTNERS) {
    assert.ok(new RegExp(partner, "i").test(document), `the document does not name ${partner}`);
  }
  for (const thing of ["reliability", "specialisations", "trust_tier", "interactions", "last_verified_at"]) {
    assert.ok(document.includes(thing), `the document does not name ${thing}`);
  }
});
