"""The FROST threshold quorum at the verifier's edge (SPEC §20.5, ADR 0007).

The wire carries one 64-byte Ed25519 signature from a group key. A verifier checks it with Ed25519
and nothing else: no group arithmetic, no shares, no library. That is not a shortcut, it is the
property the scheme was chosen for - an aggregate FROST signature is an ordinary RFC 8032 signature.

What this module cannot do is re-run the signing session. FROST signing shares are opaque packages
that only the library that produced them can consume, so a second implementation cannot rebuild the
group from a secret and aggregate again; the protocol-level vectors say so and are not claimed here.
"""
import base64

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .quorum import quorum_statement
from .wire import decode_multibase, require, WireError

SCHEME = "frost-ed25519-rfc9591"


def verify_quorum_signature(statement, signature, group_key):
    """One Ed25519 verification. Returns True or raises `quorum-signature`."""
    raw = decode_multibase(group_key, "verification")
    require(len(raw) == 32, "quorum-signature", "a group key is 32 bytes")
    try:
        sig = base64.urlsafe_b64decode(signature + "=" * (-len(signature) % 4))
    except Exception:
        raise WireError("quorum-signature", "the signature is not base64url")
    require(len(sig) == 64, "quorum-signature", "a FROST signature is 64 bytes")
    try:
        Ed25519PublicKey.from_public_bytes(raw).verify(sig, statement.encode("utf-8"))
    except Exception:
        raise WireError("quorum-signature", "the signature does not verify under the group key")
    return True


def verify_frost_quorum(passport, quorum_groups):
    """The checks a verifier can make on a FROST envelope, in the order that matters.

    An unaccepted group key is a shortfall, not a failure: an assurance nobody offered is not a
    contradiction. A retired key, another passport's statement, or a signature that does not verify
    is a failure.
    """
    meta = passport["passport_meta"]
    signature = passport.get("passport_signature") or {}
    statement = quorum_statement(meta)
    verdict = {"met": False, "quorum_scheme": "frost", "statement": statement, "counted": [],
               "problems": [], "refusals": []}
    if signature.get("scheme") != SCHEME:
        verdict["problems"].append(f"the envelope's scheme is {signature.get('scheme')!r}, not {SCHEME!r}")
        return verdict
    if signature.get("statement") != statement:
        verdict["problems"].append("the envelope signs a different statement than this passport's, so it attests some other passport")
        return verdict
    group_key = signature.get("group_key")
    group = (quorum_groups or {}).get(group_key)
    if group is None:
        verdict["refusals"].append(f"{group_key}: not a group key this verifier accepts")
        return verdict
    retired = group.get("retired_at")
    if isinstance(retired, str) and retired:
        verdict["problems"].append(f"{group_key}: this group key was retired at {retired}")
        return verdict
    try:
        verify_quorum_signature(statement, signature.get("signature") or "", group_key)
    except WireError as err:
        verdict["problems"].append(str(err))
        return verdict
    verdict["met"] = True
    return verdict
