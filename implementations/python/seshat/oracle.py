# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Ahmed Salama
"""The platform distribution Θ_P (SPEC §12.27, R-053 and R-058), as a second implementation.

The point of a second implementation is that the numbers come out the same from a different language
reading the same rule: sort the scores, read the position ``(n-1)*q/100``, interpolate between the two
order statistics, round half-up to two decimals, and take the population deviation (divide by n). The
arithmetic is integer throughout, at the same scale the TypeScript side uses, so nothing here depends on
how a particular runtime rounds a float.

An empty set has no distribution: the caller gets ``None``, not a distribution over nothing.
"""

SCALE = 10**6
QUANTILE_POINTS = (10, 25, 50, 75, 90)
DISTRIBUTION_FORMULA = "seshat-platform-distribution-v1"


def _scaled(value):
    """A two-to-six-decimal score string as an integer at 10^-6, or None when it is not one."""
    if not isinstance(value, str):
        return None
    whole, dot, fraction = value.partition(".")
    if not whole.isdigit() or (dot and not (fraction.isdigit() and 1 <= len(fraction) <= 6)):
        return None
    if dot and not fraction.isdigit():
        return None
    scaled = int(whole) * SCALE + (int(fraction.ljust(6, "0")) if dot else 0)
    if scaled > 100 * SCALE:
        return None
    return scaled


def _div_round(numerator, denominator):
    """Integer division rounded half-up, for non-negative values."""
    if denominator == 0:
        return 0
    return (2 * numerator + denominator) // (2 * denominator)


def _round2(value):
    return _div_round(value, 10**4) * 10**4


def _format(value, places=2):
    unit = 10 ** (6 - places)
    rounded = _div_round(value, unit)
    return f"{rounded // 10**places}.{rounded % 10**places:0{places}d}"


def _isqrt(value):
    if value < 2:
        return value
    x = value
    y = (x + 1) // 2
    while y < x:
        x = y
        y = (x + value // x) // 2
    return x


def platform_distribution(scores):
    """Θ_P over a set of scores, or None when the set is empty."""
    if not scores:
        return None
    values = []
    for score in scores:
        parsed = _scaled(score)
        if parsed is None:
            raise ValueError(f"{score!r} is not a score between 0 and 100")
        values.append(parsed)
    values.sort()
    n = len(values)
    total = sum(values)
    squares = sum(value * value for value in values)

    mu = _round2(_div_round(total, n))
    # Population variance: (n·Σx² - (Σx)²) / n², at twice the score scale, then the integer square root.
    variance = (n * squares - total * total) // (n * n)
    sigma = _round2(_isqrt(variance))

    quantiles = {}
    for point in QUANTILE_POINTS:
        numerator = (n - 1) * point
        lower = numerator // 100
        remainder = numerator % 100
        below = values[lower]
        above = values[min(lower + 1, n - 1)]
        quantiles[str(point)] = _format(_round2(below + _div_round((above - below) * remainder, 100)))

    return {
        "formula": DISTRIBUTION_FORMULA,
        "family": "empirical",
        "mu": _format(mu),
        "sigma": _format(sigma),
        "n": n,
        "quantiles": quantiles,
    }
