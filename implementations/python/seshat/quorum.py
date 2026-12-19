"""Quorum envelope and counted set, from SPEC §§20.1–20.4."""
from .wire import b64, canonical, is_did, require, unpack, verify


def quorum_statement(meta):
    return b64(canonical({name: meta[name] for name in ("seshat_version", "passport_hash", "valid_until")}))


def verify_quorum(passport, subject, *, trusted_cards, now):
    from .passport import archive_key, verify_card_signature
    meta = passport["passport_meta"]
    require("passport_signature" not in meta, "threshold-quorum", "signature envelope must be top-level")
    if "passport_signature" not in passport and "threshold" not in meta:
        return None
    threshold = meta.get("threshold")
    require(isinstance(threshold, dict), "threshold-quorum", "missing threshold declaration")
    k, n, signers = (threshold.get(name) for name in ("k", "n", "signers"))
    require(type(k) is int and type(n) is int and 1 <= k <= n and isinstance(signers, list) and
            len(signers) == n and all(is_did(s) and s != subject for s in signers) and len(set(signers)) == n,
            "threshold-quorum", "invalid signer set")
    if "passport_signature" not in passport:
        return dict(k=k, n=n, met=False, counted=[], rejected=[])
    envelope = passport["passport_signature"]
    statement = quorum_statement(meta)
    require(isinstance(envelope, dict) and envelope.get("statement") == statement and
            isinstance(envelope.get("shares"), list), "threshold-quorum", "malformed or mismatched envelope")
    counted, seen, rejected = [], set(), []
    for share in envelope["shares"]:
        require(isinstance(share, dict) and isinstance(share.get("kid"), str), "threshold-quorum", "missing share kid")
        kid, token = share["kid"], share.get("jws")
        did, sep, fragment = kid.partition("#")
        require(sep and fragment.startswith("verification-") and did != subject, "threshold-quorum", "ineligible kid")
        head, raw, _, _ = unpack(token)
        require(head.get("typ") == "seshat-threshold+jws" and head.get("kid") == kid and raw == statement.encode("ascii"),
                "threshold-quorum", "share covered a different statement or kid")
        if did not in signers or did in seen:
            rejected.append(did)
            continue
        seen.add(did)
        if did not in trusted_cards:
            rejected.append(did)
            continue
        card = verify_card_signature(trusted_cards[did], did, check_key_time=True)
        # A share has no signed iat; use verifier now until §20 pins the clock.
        key = archive_key(card, kid, at=now)
        verify(token, key, check="threshold-quorum")
        counted.append(did)
    return dict(k=k, n=n, met=len(counted) >= k, counted=counted, rejected=rejected)
