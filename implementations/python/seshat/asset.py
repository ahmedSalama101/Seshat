# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Ahmed Salama

"""The value of a passport as an asset (SPEC 12.27, R-087).

A registry computes the value and the party buying the asset recomputes it, so the formula is the
wire: `value = (reputation / 100) * (1 + min(verified_tasks, 10000) / 10000) * tier`. Written here
independently of the TypeScript side, from the spec and the `asset-value` vector, with `Decimal`
because a value that differs in the sixth decimal place between two implementations is two prices.

Nothing here reads a self-declared field: the inputs are C4's attested reputation and its lifetime
verified task count. A passport with no economic record has no value to state, and this raises rather
than returning zero, because zero is a price.
"""

from decimal import Decimal, ROUND_HALF_UP

from .wire import WireError

TIER_MULTIPLIERS = {
    "bronze": Decimal("1"),
    "silver": Decimal("1.25"),
    "gold": Decimal("1.5"),
    "platinum": Decimal("2"),
}

#: A passport cannot inflate itself by counting more tasks than this.
TASK_CAP = 10_000


def asset_value(reputation, verified_tasks, tier):
    """The value in the asset's unit, to six decimal places."""
    if isinstance(reputation, bool) or not isinstance(reputation, (int, float)):
        raise WireError("reputation must be a number")
    if reputation < 0 or reputation > 100:
        raise WireError(f"reputation must be between 0 and 100, got {reputation}")
    if isinstance(verified_tasks, bool) or not isinstance(verified_tasks, int):
        raise WireError("verifiedTasks must be a whole number")
    if verified_tasks < 0:
        raise WireError(f"verifiedTasks must be at least 0, got {verified_tasks}")
    if tier not in TIER_MULTIPLIERS:
        raise WireError(f"tier must be one of {', '.join(TIER_MULTIPLIERS)}, got {tier!r}")
    tasks = min(verified_tasks, TASK_CAP)
    value = (
        (Decimal(str(reputation)) / Decimal(100))
        * (Decimal(1) + Decimal(tasks) / Decimal(TASK_CAP))
        * TIER_MULTIPLIERS[tier]
    )
    return f"{value.quantize(Decimal('0.000001'), rounding=ROUND_HALF_UP):f}"
