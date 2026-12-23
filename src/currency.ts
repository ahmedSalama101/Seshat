// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Ahmed Salama

/**
 * What a currency is here: a named unit, and nothing more.
 *
 * Money in this protocol is a decimal amount and a name. The name used to be a three-letter fiat
 * code and nothing else, which quietly said that every amount is a national currency. A rail that
 * settles in a token does not price in one: an agreement can be priced in USDC, and then `USDC` is
 * the unit both sides write.
 *
 * The name is a label and never an authority. Two amounts are the same money when the amount and
 * the name are both identical, character for character: nothing here converts, and nothing here
 * knows a rate. That is deliberate. A rate is a price with its own time, source and spread, and a
 * protocol that guessed one would be inventing an exchange it cannot see.
 *
 * Case is part of the name. `usdc` is refused rather than folded to `USDC`, because a fold would
 * make two different strings the same money in some places and not others, and a payment would be
 * compared in the unit its writer happened to type.
 */

/** A unit name: three or more characters, starting with a letter, upper case only. */
export const CURRENCY = /^[A-Z][A-Z0-9]{2,11}$/;

/** The rule in words, for the error a reader sees. */
export const CURRENCY_RULE = 'a three-letter fiat code such as "EUR", or a named token such as "USDC"';

/** Whether a value names a unit this protocol will compare amounts in. */
export function isCurrency(value: unknown): value is string {
  return typeof value === "string" && CURRENCY.test(value);
}
