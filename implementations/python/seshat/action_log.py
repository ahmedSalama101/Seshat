# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Ahmed Salama
"""The action log (SPEC §12.11), as a second implementation of the same wire rules.

A chain of what an agent did: each entry carries ``seq``, ``at``, ``subject``, ``kind``, ``facts``,
``prev`` and a hash over the canonical entry, and a witness signs ``{hash, seq}``. Editing an entry
changes its hash, which breaks the next entry's ``prev``; a forger who recomputes the hash still has
to rewrite every later entry, and each rewrite invalidates that entry's witness signature.

Two rules keep the log from becoming a second passport: every kind publishes its whole allowed
member set, so an entry cannot carry the personal data behind an action, and a kind nobody published
is refused rather than ignored.

The score is a function of the chain, computed in exact integer arithmetic, so both implementations
agree on the digits. A chain that does not verify is never scored.
"""

from .wire import WireError, digest, instant, unpack, verify
from .passport import archive_key, verify_card_signature

ACTION_LOG_VERSION = "seshat-action-log-v1"
ACTION_SCORE_FORMULA = "seshat-action-score-v1"

# kind -> (weight in thousandths, the whole set of members an entry of that kind may carry)
ACTION_KINDS = {
    "passport.issued@1": (250, frozenset({"passport_hash"})),
    "passport.updated@1": (100, frozenset({"passport_hash", "previous_version_hash"})),
    "key.rotated@1": (100, frozenset({"key_id"})),
    "identity.verified@1": (500, frozenset({"provider", "assurance_level"})),
    "work.agreement@1": (500, frozenset({"agreement_id", "terms_hash"})),
    "work.completed@1": (1000, frozenset({"agreement_id", "attestation_id"})),
    "payment.settled@1": (500, frozenset({"receipt_id", "rail"})),
    "message.sent@1": (50, frozenset({"thread_id"})),
}

SCALE = 1_000_000
HALF_LIFE_MS = 365 * 86_400_000


def action_hash(body):
    """The hash of an entry: everything that is signed, and nothing that signs it."""
    return digest({"v": ACTION_LOG_VERSION, **body})


def validate_body(body):
    """What is wrong with an entry's shape, as a list. Empty means it may be appended."""
    issues = []
    seq = body.get("seq")
    if type(seq) is not int or seq < 0:
        issues.append("seq must be a non-negative integer")
    try:
        instant(body.get("at"))
    except WireError:
        issues.append("at must be an RFC 3339 timestamp with an offset")
    kind = body.get("kind")
    spec = ACTION_KINDS.get(kind) if isinstance(kind, str) else None
    if spec is None:
        issues.append(f"{kind!r} is not a published kind: a reader cannot know what it means, so it is refused")
        return issues
    facts = body.get("facts")
    if not isinstance(facts, dict):
        issues.append("facts must be an object")
        return issues
    for key, value in facts.items():
        if key not in spec[1]:
            issues.append(f"{kind} may not carry {key}: an entry carries what proves the action, "
                          "never the personal data behind it")
        if not isinstance(value, str) or not value:
            issues.append(f"facts.{key} must be a non-empty string")
    if body.get("prev") is not None and not isinstance(body.get("prev"), str):
        issues.append("prev must be a hash or null")
    return issues


def _at(entry):
    """The entry's instant, or 0 when it has none: a missing time is already an entry-shape failure."""
    try:
        return instant(entry.get("at"))
    except WireError:
        return 0


def _isqrt(value):
    if value < 2:
        return value
    x = value
    y = (x + 1) // 2
    while y < x:
        x = y
        y = (x + value // x) // 2
    return x


def decay_factor(age_ms, half_life_ms=HALF_LIFE_MS):
    """``2^(-age/halfLife)`` as a scaled integer, the same steps as the TypeScript side."""
    if age_ms <= 0:
        return SCALE
    factor = SCALE
    remaining = age_ms
    while remaining >= half_life_ms:
        factor //= 2
        remaining -= half_life_ms
        if factor == 0:
            return 0
    if remaining == 0:
        return factor
    fraction = int(remaining / half_life_ms * 1_000_000 + 0.5) * SCALE // 1_000_000
    # The first bit is half of a half-life, which is 2^(-1/2) and not 2^(-1).
    root = _isqrt(SCALE * SCALE // 2)
    half = SCALE // 2
    step = 0
    while step < 20 and fraction > 0:
        if fraction >= half:
            factor = factor * root // SCALE
            fraction -= half
        fraction *= 2
        root = _isqrt(root * SCALE)
        step += 1
    return factor


def action_score(entries, now):
    """Score a log: what the agent did, weighted by kind, decaying with age."""
    weight = 0
    counted = {}
    for entry in entries:
        spec = ACTION_KINDS.get(entry.get("kind"))
        if spec is None:
            continue
        try:
            at = instant(entry.get("at"))
        except WireError:
            continue
        if at > now:
            continue
        # ``instant`` reads in seconds; the decay is defined in milliseconds, as the TypeScript side.
        weight += spec[0] * decay_factor(int(round((now - at) * 1000))) // 1000
        counted[entry["kind"]] = counted.get(entry["kind"], 0) + 1
    half_weight = 8 * SCALE
    numerator = 100 * weight * SCALE
    denominator = weight + half_weight
    score_scaled = (numerator + denominator // 2) // denominator if denominator else 0
    whole, fraction = divmod(score_scaled, SCALE)
    return {
        "formula": ACTION_SCORE_FORMULA,
        "score": f"{whole}.{fraction // 10_000:02d}",
        "counted": [{"kind": kind, "entries": counted[kind]} for kind in sorted(counted)],
        "weight": str(weight),
    }


def _role_for(fragment):
    """Which key role a kid names: an agent may sign with its assertion key, not only its verification key."""
    return "assertion" if fragment.startswith("assertion") else "verification"


def _key_id(jws):
    """The kid of a compact JWS, without verifying it."""
    try:
        header, _raw, _sig, _message = unpack(jws)
    except WireError:
        return None
    kid = header.get("kid")
    return kid if isinstance(kid, str) else None


def verify_action_log(entries, *, witness_cards=None, subject=None, now):
    """Verify a chain end to end, and score it if it holds.

    Every failure is a line rather than a refusal, so a reader can see which entry broke and why; a
    chain with any failed line is not scored, because a number over a chain that does not verify is
    a number nobody could reproduce.
    """
    cards = witness_cards or {}
    errors = []
    checks = {}
    if not entries:
        checks["chain"] = "skipped"
        return {"valid": False, "length": 0, "head": None, "score": None, "counted": [],
                "checks": checks, "errors": errors}
    previous = None
    witnesses = set()
    for index, entry in enumerate(entries):
        where = f"entry {index}"
        if entry.get("seq") != index:
            errors.append(f"chain: {where} has seq {entry.get('seq')}: a gap or a repeat in the sequence "
                          "is a missing or inserted entry")
        if (previous or {}).get("hash") != entry.get("prev"):
            errors.append(f"chain: {where} links to {entry.get('prev')!r}, and the entry before it hashes "
                          f"to {(previous or {}).get('hash')!r}")
        recomputed = action_hash({key: entry.get(key) for key in ("seq", "at", "subject", "kind", "facts", "prev")})
        if recomputed != entry.get("hash"):
            errors.append(f"entry-hash: {where} hashes to {recomputed} and says it is {entry.get('hash')}: "
                          "the entry was edited after it was signed")
        issues = validate_body(entry)
        if issues:
            errors.append(f"entry-shape: {where}: {'; '.join(issues)}")
        if subject is not None and entry.get("subject") != subject:
            errors.append(f"entry-shape: {where} is about {entry.get('subject')}, and this log belongs to {subject}")
        if previous is not None and _at(entry) < _at(previous):
            errors.append(f"entry-shape: {where} is dated before the entry it follows")
        if not errors:
            kid = _key_id(entry.get("witness_sig", ""))
            origin, mark, bare = (kid or "").partition("#")
            if not mark:
                errors.append(f"witness-signature: {where} is signed with no readable kid")
            elif origin not in cards:
                errors.append(f"witness-signature: {where} is signed by {origin}, and this verifier holds no "
                              "card for it: a witness nobody configured is a stranger")
            else:
                try:
                    card = verify_card_signature(cards[origin], origin, check_key_time=True)
                    key = archive_key(card, kid, _role_for(bare), at=instant(entry.get("at")))
                    verify(entry["witness_sig"], key, typ="seshat-action-entry+jws", check="witness-signature")
                    witnesses.add(origin)
                except WireError as exc:
                    errors.append(f"witness-signature: {where}: {exc}")
        previous = entry
    if errors:
        return {"valid": False, "length": len(entries), "head": entries[-1].get("hash"), "score": None,
                "counted": [], "checks": checks, "errors": errors}
    checks["chain"] = "pass"
    checks["witness-signature"] = "pass"
    score = action_score(entries, now)
    checks["action-score"] = "pass"
    return {"valid": True, "length": len(entries), "head": entries[-1]["hash"], "score": score["score"],
            "counted": score["counted"], "weight": score["weight"], "checks": checks, "errors": errors,
            "witnesses": sorted(witnesses)}
