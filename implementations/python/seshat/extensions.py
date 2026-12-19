"""Small wire primitives covered by the supplied vectors."""
import hashlib
import zlib
from urllib.parse import urlsplit

from .schema import validate
from .wire import b64, canonical, claims, digest, is_did, is_hash, require, sha3, unb64, verify, WireError


def credentials_object(passport):
    return dict(binding="seshat-passport-envelope-v1", credentials=passport["credentials"],
                attestations=passport.get("attestations", []), creator_attestation=passport.get("creator_attestation"),
                update_proof=passport.get("update_proof"))


def credentials_hash(passport):
    return digest(credentials_object(passport))


def disclosure(salt, name, value):
    return b64(canonical([salt, name, value] if name is not None else [salt, value]))


def disclosure_digest(encoded):
    return b64(hashlib.sha256(encoded.encode("ascii")).digest())


def tier_input(client, worker, nonce, *, authority=None, tier=None):
    if authority is None and tier is None:
        return f"seshat:tier:{client}:{worker}:{nonce}"
    require(is_did(authority) and tier in ("bronze", "silver", "gold", "platinum"), "tier-commitment")
    return f"seshat:tier:v2:{authority}:{tier}:{client}:{worker}:{nonce}"


def tier_commitment(client, worker, nonce, **kw):
    # Hash preimage construction only, not an issuance or nonce-quality API.
    return sha3(tier_input(client, worker, nonce, **kw).encode("utf-8"))


def bitstring(size, indices):
    require(type(size) is int and 0 < size <= 8 * 16 * 1024**2 and size % 8 == 0, "status-list")
    raw = bytearray(size // 8)
    for i in indices:
        require(type(i) is int and 0 <= i < size, "status-list", "index out of range")
        raw[i >> 3] |= 0x80 >> (i & 7)
    return bytes(raw)


def status_bit(raw, index):
    require(type(index) is int and 0 <= index < len(raw) * 8, "status-list", "index out of range")
    return bool(raw[index >> 3] & (0x80 >> (index & 7)))


def encode_status(raw):
    # The vector's zero MTIME, XFL=2, OS=3 match zlib's level-9 GZIP stream.
    stream = zlib.compressobj(9, wbits=31)
    return b64(stream.compress(raw) + stream.flush())


def decode_status(encoded, *, limit=16 * 1024**2):
    try:
        data, output = unb64(encoded), bytearray()
        while data:
            stream = zlib.decompressobj(wbits=31)
            output.extend(stream.decompress(data, limit + 1 - len(output)))
            require(stream.eof and len(output) <= limit, "status-list", "oversize or truncated list")
            data = stream.unused_data
        require(output, "status-list", "empty list")
        return bytes(output)
    except zlib.error as exc:
        raise WireError("status-list", "invalid GZIP stream") from exc


def window(body, now, skew=60):
    iat, nbf, exp = (body.get(k) for k in ("iat", "nbf", "exp"))
    require(all(type(v) is int for v in (iat, nbf, exp)) and max(iat, nbf) < exp and
            nbf <= now + skew and exp >= now - skew,
            "validity-window", "missing, unordered, not-yet-valid, or expired NumericDate")


def status_claims(token, subject, key, *, list_id=None, now=None, last_serial=None,
                  known_issuer=None, max_age=None):
    header, body = claims(token)
    verify(token, key, typ="JWT")
    require(body.get("iss") != subject, "status-list-issuer-is-subject")
    require(known_issuer is not None and body.get("iss") == known_issuer and
            header["kid"].partition("#")[0] == known_issuer, "status-list", "untrusted list issuer")
    require(now is not None, "status-list", "verification time required")
    validate("status-list", "status-list-credential", body, "status-list")
    window(body, now)
    require(max_age is None or now - body["iat"] <= max_age, "status-list", "stale list")
    info = body.get("credentialSubject")
    require(isinstance(info, dict) and info.get("statusPurpose") == "revocation" and
            body.get("jti") == list_id and list_id is not None, "status-list", "wrong purpose or list identifier")
    serial = info.get("serial")
    require(type(serial) is int and serial >= 0 and (last_serial is None or serial >= last_serial),
            "status-list", "invalid serial or rollback")
    return serial, decode_status(info.get("encodedList"))


POSSESSION_KEYS = {"typ", "did", "passport_hash", "credentials_hash", "did_document_hash", "kind",
                   "issuer_role", "home_registry", "iat"}


def verify_possession(token, key, *, expected, now):
    header, body = claims(token)
    require(set(body) == POSSESSION_KEYS and body["typ"] == "seshat-registration-possession" and
            is_did(body["did"]) and all(is_hash(body[k]) for k in
            ("passport_hash", "credentials_hash", "did_document_hash")) and type(body["iat"]) is int and
            now - 300 <= body["iat"] <= now + 60 and header["kid"].startswith(body["did"] + "#verification-"),
            "registration-possession")
    # The caller authorizes the key and expected record, including home binding.
    verify(token, key, expected=canonical(expected), typ="JWT", check="registration-possession")
    return body


def trust_list_claims(token, issuer, key, *, now, last_serial=None, last_payload_hash=None, expected=None):
    header, body = claims(token)
    signed_payload = verify(token, key, typ="JWT", expected=expected)
    require(body.get("iss") == issuer and header["kid"].startswith(issuer + "#verification-"), "trust-list")
    validate("trust-list", "trust-list-credential", body, "trust-list")
    window(body, now)
    info, oap = body.get("credentialSubject"), body.get("seshat")
    require(isinstance(info, dict) and isinstance(oap, dict) and
            isinstance(oap.get("type"), list) and "SeshatRegistryTrustListCredential" in oap["type"], "trust-list")
    serial, records = info.get("serial"), info.get("registries")
    require(type(serial) is int and serial >= 0 and (last_serial is None or serial >= last_serial)
            and isinstance(records, list), "trust-list", "invalid serial, rollback or registry list")
    require(last_serial != serial or last_payload_hash is None or sha3(signed_payload) == last_payload_hash,
            "trust-list", "same serial with different signed payload")
    for record in records:
        require(isinstance(record, dict) and is_did(record.get("did"))  and
                type(record.get("max_path_length", 0)) is int and record.get("max_path_length", 0) >= 0 and
                isinstance(record.get("url"), str) and urlsplit(record["url"]).scheme == "https" and
                urlsplit(record["url"]).hostname, "trust-list", "invalid registry entry")
    unique = {}
    for item in records:
        if item["did"] != issuer:
            unique.setdefault(item["did"], item)
    return serial, list(unique.values())
