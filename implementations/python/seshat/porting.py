# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Ahmed Salama
"""Porting a score between networks (SPEC §12.18, R-057 and R-058), as a second implementation.

The rank travels, not the number. Each network publishes its own parameters as a signed object; a
verifier ports only between two networks whose objects it holds and whose signatures check. No
parameters means no porting, and the score stays a claim by whoever ported it.

The interpolation is the one the TypeScript side publishes: linear between the five quantile points,
clamped at the ends, rounded once at the end. Two implementations that disagree here would produce two
different scores from the same evidence, which is the thing the vector exists to catch.
"""

from .wire import WireError, canonical, digest, instant, json_loads, require, unpack, verify
from .passport import archive_key, claims as jws_claims, verify_card_signature

PORTING_FORMULA = "seshat-quantile-porting-v1"
QUANTILE_POINTS = (10, 25, 50, 75, 90)
PORTING_GAMMAS = ("1.00", "0.85", "0.70")
NETWORK_PARAMETERS_TYP = "seshat-network-parameters+jws"


def _decimal(value):
    return isinstance(value, str) and _is_decimal(value)


def _is_decimal(value):
    try:
        float(value)
    except (TypeError, ValueError):
        return False
    return bool(value) and value.replace(".", "", 1).replace("-", "", 1).isdigit()


def validate_parameters(claim):
    """Problems with a parameters object, as a list."""
    issues = []
    if not isinstance(claim, dict):
        return ["the parameters must be an object"]
    if not isinstance(claim.get("iss"), str) or not claim.get("iss", "").startswith("did:seshat:"):
        issues.append("iss must be the publishing network's did:seshat identifier")
    if not isinstance(claim.get("network"), str) or not claim.get("network", "").strip():
        issues.append("network must be a non-empty name")
    if claim.get("formula") != PORTING_FORMULA:
        issues.append(f"formula must be {PORTING_FORMULA}")
    if claim.get("family") != "empirical":
        issues.append("family must be empirical: a distribution this verifier cannot compute from the "
                      "published quantiles is refused rather than approximated")
    for key in ("mu", "sigma"):
        if not _decimal(claim.get(key)):
            issues.append(f"{key} must be a decimal string")
    n = claim.get("n")
    if not isinstance(n, int) or n <= 0:
        issues.append("n must be a positive whole number of observations")
    quantiles = claim.get("quantiles")
    if not isinstance(quantiles, dict):
        issues.append("quantiles must be an object keyed by point")
    else:
        for point in QUANTILE_POINTS:
            if not _decimal(quantiles.get(str(point))):
                issues.append(f"quantiles.{point} must be a decimal string")
        for key in quantiles:
            if key not in {str(p) for p in QUANTILE_POINTS}:
                issues.append(f"quantiles.{key} is not one of the points the papers name")
        ordered = [float(quantiles.get(str(p), "nan")) if _decimal(quantiles.get(str(p))) else None for p in QUANTILE_POINTS]
        for index in range(1, len(ordered)):
            if ordered[index] is not None and ordered[index - 1] is not None and ordered[index] < ordered[index - 1]:
                issues.append("the quantiles must not decrease")
                break
    try:
        instant(claim.get("published_at"))
    except WireError:
        issues.append("published_at must be an RFC 3339 timestamp with an offset")
    allowed = {"iss", "network", "formula", "family", "mu", "sigma", "n", "quantiles", "published_at"}
    for key in claim:
        if key not in allowed:
            issues.append(f"{key} is not a member of a network parameters object")
    return issues


def rank_in(score, parameters):
    """The rank a score stands at, by linear interpolation between the published points."""
    points = [(p / 100.0, float(parameters["quantiles"][str(p)])) for p in QUANTILE_POINTS]
    if score <= points[0][1]:
        return points[0][0]
    if score >= points[-1][1]:
        return points[-1][0]
    for index in range(1, len(points)):
        lower, upper = points[index - 1], points[index]
        if score <= upper[1]:
            span = upper[1] - lower[1]
            within = 0.0 if span == 0 else (score - lower[1]) / span
            return lower[0] + within * (upper[0] - lower[0])
    return points[-1][0]


def score_at_rank(rank, parameters):
    """The score at a rank, the inverse of :func:`rank_in`."""
    points = [(p / 100.0, float(parameters["quantiles"][str(p)])) for p in QUANTILE_POINTS]
    if rank <= points[0][0]:
        return points[0][1]
    if rank >= points[-1][0]:
        return points[-1][1]
    for index in range(1, len(points)):
        lower, upper = points[index - 1], points[index]
        if rank <= upper[0]:
            span = upper[0] - lower[0]
            within = 0.0 if span == 0 else (rank - lower[0]) / span
            return lower[1] + within * (upper[1] - lower[1])
    return points[-1][1]


def port_score(*, score, source, destination, gamma):
    """Port a score from one network's distribution to another's."""
    require(gamma in PORTING_GAMMAS, "porting",
            f"gamma must be one of {', '.join(PORTING_GAMMAS)}: the papers name three conditions")
    require(source.get("formula") == PORTING_FORMULA and destination.get("formula") == PORTING_FORMULA, "porting",
            "both networks must publish parameters for this formula")
    rank = rank_in(score, source)
    ported = score_at_rank(rank * float(gamma), destination)
    return {
        "formula": PORTING_FORMULA,
        "score": f"{ported:.2f}",
        "rank_in_source": f"{rank:.4f}",
        "gamma": gamma,
        "from_network": source.get("network"),
        "to_network": destination.get("network"),
    }


def _read_parameters(jws, side, cards, errors):
    if jws is None:
        return None
    try:
        header, claim = jws_claims(jws)
    except WireError:
        errors.append(f"porting-parameters: {side} is not a compact JWS")
        return None
    issues = validate_parameters(claim)
    if issues:
        errors.append(f"porting-parameters: {side}: {'; '.join(issues)}")
        return None
    card = cards.get(claim.get("iss"))
    if card is None:
        errors.append(f"porting-parameters: {claim.get('iss')} published the {side} parameters, and this "
                      "verifier holds no card for it")
        return None
    try:
        card_body = verify_card_signature(card, claim["iss"], check_key_time=True)
        key = archive_key(card_body, header["kid"], at=instant(claim["published_at"]))
        verify(jws, key, typ=NETWORK_PARAMETERS_TYP, check="porting-parameters")
    except WireError as exc:
        errors.append(f"porting-parameters: {side}: {exc}")
        return None
    return claim


def verify_porting(*, score, claimed, gamma, source_parameters=None, destination_parameters=None, cards=None):
    """Check a ported score by recomputing it from the two networks' published parameters."""
    errors = []
    checks = {}
    cards = cards or {}
    source = _read_parameters(source_parameters, "source", cards, errors)
    destination = _read_parameters(destination_parameters, "destination", cards, errors)
    if errors:
        return {"status": "fail", "ported": None, "checks": checks, "errors": errors}
    if source is None or destination is None:
        checks["porting-parameters"] = "skipped"
        return {"status": "claim", "ported": None, "checks": checks, "errors": errors}
    checks["porting-parameters"] = "pass"
    try:
        ported = port_score(score=score, source=source, destination=destination, gamma=gamma)
    except WireError as exc:
        errors.append(f"porting: {exc}")
        return {"status": "fail", "ported": None, "checks": checks, "errors": errors}
    if ported["score"] != claimed:
        errors.append(f"porting: stated {claimed}, recomputed {ported['score']}")
        checks["porting"] = "fail"
        return {"status": "fail", "ported": ported, "checks": checks, "errors": errors}
    checks["porting"] = "pass"
    return {"status": "ported", "ported": ported, "checks": checks, "errors": errors}
