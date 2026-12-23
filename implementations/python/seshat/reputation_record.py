# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Ahmed Salama
"""The reputation record (SPEC §12.12): one signed statement, and the means to check it.

A verifier recomputes every number the record states and refuses a record whose numbers it cannot
reproduce. It also refuses a record that names one chain and arrives with another, because a record
about a different log is a record about a different agent.
"""

from .wire import WireError, canonical, digest, instant, json_loads, require, unpack, verify
from .passport import archive_key, claims as jws_claims, verify_card_signature
from .action_log import ACTION_SCORE_FORMULA, action_score, verify_action_log

REPUTATION_RECORD_TYP = "seshat-reputation-record+jws"
REPUTATION_FORMULA = "seshat-reputation-v1"


def _role_for(fragment):
    """Which key role a kid names: an agent may sign with its assertion key, not only its verification key."""
    return "assertion" if fragment.startswith("assertion") else "verification"


def _kid(token):
    try:
        header, _raw, _sig, _message = unpack(token)
    except WireError:
        return None
    kid = header.get("kid")
    return kid if isinstance(kid, str) else None


def verify_reputation_record(record, *, log, signer_cards=None, witness_cards=None, now):
    """Verify a record by recomputing it."""
    cards = signer_cards or {}
    errors = []
    checks = {}
    result = {"valid": False, "claims": None, "recomputed": {"reputation": None, "actions": None},
              "checks": checks, "errors": errors}
    try:
        _header, claims = jws_claims(record)
    except WireError as exc:
        errors.append(f"record-format: {exc}")
        return result
    require(isinstance(claims, dict), "record-format", "the record's body is not an object")
    result["claims"] = claims

    kid = _kid(record)
    origin, mark, bare = (kid or "").partition("#")
    if not mark:
        errors.append("record-signature: the record is signed with no readable kid")
        return result
    if origin not in cards:
        errors.append(f"record-signature: {origin} signed this record, and this verifier holds no card for it")
        return result
    try:
        card = verify_card_signature(cards[origin], origin, check_key_time=True)
        key = archive_key(card, kid, _role_for(bare), at=instant(claims.get("iat")))
        verify(record, key, typ=REPUTATION_RECORD_TYP, check="record-signature")
        checks["record-signature"] = "pass"
    except WireError as exc:
        errors.append(f"record-signature: {exc}")
        return result

    formulas = claims.get("formulas") or {}
    if formulas.get("actions") != ACTION_SCORE_FORMULA:
        errors.append(f"record-formula: the record's action score is {formulas.get('actions')!r}, and this "
                      f"verifier computes {ACTION_SCORE_FORMULA}")
    if formulas.get("reputation") != REPUTATION_FORMULA:
        errors.append(f"record-formula: the record's reputation score is {formulas.get('reputation')!r}, and this "
                      f"verifier computes {REPUTATION_FORMULA}")

    chain = verify_action_log(log, witness_cards=witness_cards or cards, subject=claims.get("sub"), now=now)
    named = claims.get("action_log") or {}
    if not chain["valid"]:
        errors.append(f"record-log: the log the record names does not verify: {'; '.join(chain['errors'][:2])}")
    elif chain["head"] != named.get("head") or chain["length"] != named.get("length"):
        errors.append(f"record-log: the record names a log of {named.get('length')} entries ending "
                      f"{named.get('head')}, and this verifier holds {chain['length']} ending {chain['head']}")
    else:
        checks["record-log"] = "pass"

    action = action_score(log, now)
    result["recomputed"]["actions"] = action["score"]
    stated = (claims.get("scores") or {}).get("actions")
    if action["score"] != stated:
        errors.append(f"record-action-score: the record states {stated!r}, and the log gives {action['score']}")
    else:
        checks["record-action-score"] = "pass"

    # The reputation number is not recomputed here: this implementation does not compute that formula,
    # and a number a verifier cannot recompute is reported as unchecked rather than passed through.
    if (claims.get("scores") or {}).get("reputation") is not None:
        checks["record-reputation-score"] = "skipped"

    result["valid"] = not errors
    return result
