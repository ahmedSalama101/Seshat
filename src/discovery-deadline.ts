// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

import { PassportError } from "./issue.js";

export const DISCOVERY_DEADLINE_MESSAGE = "the discovery deadline left work unchecked";

export class DiscoveryDeadlineExceeded extends PassportError {
  constructor() { super(DISCOVERY_DEADLINE_MESSAGE); }
}

export function checkDiscoveryDeadline(shouldStop?: () => boolean): void {
  if (shouldStop?.()) throw new DiscoveryDeadlineExceeded();
}
