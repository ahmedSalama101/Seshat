// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * The published extension register (SPEC §12.14), in code.
 *
 * The artifact a reader can check is `docs/extensions.json`; this is the same table, and a test
 * asserts the two agree member for member, so the file and the code cannot drift apart. Adding an
 * extension is a wire change: a name and a member set nobody published is refused, and an extension
 * whose payload carries a member the register does not list is refused with it.
 */

import type { ExtensionSpec } from "./extensions.js";

export const EXTENSION_REGISTER_VERSION = "1.0";

export const EXTENSION_REGISTER: Record<string, ExtensionSpec> = {
  "payment-split@1": { members: ["agreement_id", "shares_hash"], about: "How a settled payment was divided between parties, by reference to the agreement that set the split." },
  "delivery-receipt@1": { members: ["receipt_id", "delivered_at"], about: "A pointer to the signed proof that a delivery happened, for work that has a physical or digital handover." },
};
