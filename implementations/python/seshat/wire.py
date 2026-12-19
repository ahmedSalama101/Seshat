"""Canonical bytes, hashes and compact JWS. No network operations."""
import base64
import hashlib
import json
import re
from datetime import datetime, timezone

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


class WireError(ValueError):
    """A failed check with a stable check name."""

    def __init__(self, check, detail=""):
        self.check = check
        super().__init__(f"{check}: {detail}" if detail else check)


def require(condition, check, detail=""):
    if not condition:
        raise WireError(check, detail)


def json_loads(data):
    def pairs(p):
        d = dict(p)
        require(len(d) == len(p), "format", "duplicate JSON member")
        return d

    def invalid(_):
        raise WireError("format", "nonfinite JSON number")

    try:
        if isinstance(data, bytes):
            data = data.decode("utf-8")
        return json.loads(data, object_pairs_hook=pairs, parse_constant=invalid)
    except (ValueError, TypeError) as exc:
        if isinstance(exc, WireError):
            raise
        raise WireError("format", "invalid UTF-8 JSON") from exc


def canonical(value):
    # The wire uses binary64. rfc8785 rejects integers outside its safe-integer
    # domain, so convert such Python integers to binary64 explicitly.
    def binary64(x):
        if type(x) is int and abs(x) > (1 << 53) - 1:
            return float(x)
        if isinstance(x, list):
            return [binary64(item) for item in x]
        if isinstance(x, dict):
            return {k: binary64(v) for k, v in x.items()}
        return x

    try:
        return rfc8785.dumps(binary64(value))
    except (ValueError, TypeError, OverflowError, RecursionError) as exc:
        raise WireError("schema", "not canonicalizable as RFC 8785") from exc


def sha3(data):
    return hashlib.sha3_256(data).hexdigest()


def digest(value):
    return sha3(canonical(value))


def b64(data):
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def unb64(value):
    require(isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_-]+", value), "format", "invalid base64url")
    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except ValueError as exc:
        raise WireError("format", "invalid base64url") from exc
    require(b64(raw) == value, "format", "noncanonical base64url")
    return raw


DID = re.compile(r"did:seshat:[0-9a-f]{64}")
DID_REF = re.compile(r"did:[a-z0-9]+:(?:(?:[A-Za-z0-9._-]|%[A-Fa-f0-9]{2})*:)*(?:[A-Za-z0-9._-]|%[A-Fa-f0-9]{2})+")
HEX = re.compile(r"[0-9a-f]{64}")


def is_did(value):
    return isinstance(value, str) and bool(DID.fullmatch(value))


def is_did_ref(value):
    return is_did(value) if isinstance(value, str) and value.startswith("did:seshat:") else (
        isinstance(value, str) and bool(DID_REF.fullmatch(value)))


def is_hash(value):
    return isinstance(value, str) and bool(HEX.fullmatch(value))


def instant(value):
    require(isinstance(value, str) and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)", value), "schema", "expected RFC 3339 timestamp")
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except (ValueError, OverflowError) as exc:
        raise WireError("schema", "invalid timestamp") from exc


def stamp(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def sign(payload, private, kid, *, typ="JWT"):
    raw = payload if isinstance(payload, bytes) else canonical(payload)
    message = f"{b64(canonical(dict(alg='EdDSA', typ=typ, kid=kid)))}.{b64(raw)}"
    return message + "." + b64(private.sign(message.encode("ascii")))


def unpack(token):
    require(isinstance(token, str) and token.count(".") == 2, "format", "expected compact JWS")
    a, b, c = token.split(".")
    header, raw, sig = json_loads(unb64(a)), unb64(b), unb64(c)
    require(isinstance(header, dict) and header.get("alg") == "EdDSA" and
            (isinstance(header.get("kid"), str) or (header.get("typ") == "kb+jwt" and "kid" not in header)) and "crit" not in header and "b64" not in header and len(sig) == 64,
            "format", "unsupported protected header or signature length")
    return header, raw, sig, f"{a}.{b}".encode("ascii")


def claims(token):
    header, raw, _, _ = unpack(token)
    body = json_loads(raw)
    require(isinstance(body, dict), "format", "payload must be a JSON object")
    canonical(body)
    return header, body


def verify(token, public, *, expected=None, kid=None, typ=None, check="signature"):
    header, raw, sig, message = unpack(token)
    require((expected is None or raw == expected) and (kid is None or header["kid"] == kid) and
            (typ is None or header.get("typ") == typ), check, "JWS body/header does not match")
    try:
        public.verify(sig, message)
    except (InvalidSignature, ValueError) as exc:
        raise WireError(check, "Ed25519 signature mismatch") from exc
    return raw


def jwk_key(jwk):
    require(jwk.get("kty") == "OKP" and jwk.get("crv") == "Ed25519", "issuer-key", "not an Ed25519 JWK")
    raw = unb64(jwk.get("x"))
    require(len(raw) == 32, "issuer-key", "Ed25519 key must be 32 bytes")
    return Ed25519PublicKey.from_public_bytes(raw)


B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
CODEC = {"verification": b"\xed\x01", "assertion": b"\xed\x01", "agreement": b"\xec\x01"}


def multibase(raw, role):
    require(len(raw) == 32 and role in CODEC, "issuer-key")
    n, out = int.from_bytes(CODEC[role] + raw, "big"), ""
    while n:
        n, i = divmod(n, 58)
        out = B58[i] + out
    return "z" + out


def decode_multibase(value, role):
    require(isinstance(value, str) and len(value) <= 50 and value.startswith("z") and role in CODEC,
            "issuer-key", "expected base58btc with key multicodec")
    word = value[1:]
    n = 0
    for ch in word:
        require(ch in B58, "issuer-key", "invalid base58btc")
        n = n * 58 + B58.index(ch)
    raw = b"\0" * (len(word) - len(word.lstrip("1"))) + n.to_bytes((n.bit_length() + 7) // 8, "big")
    require(len(raw) == 34 and raw[:2] == CODEC[role], "issuer-key", "incorrect key codec or length")
    return raw[2:]
