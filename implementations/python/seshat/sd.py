"""Seshat's root-digest, top-level layer selective disclosure profile."""
from copy import deepcopy
import hashlib

from .extensions import disclosure_digest, window
from .wire import (b64, claims, decode_multibase, is_did, json_loads, jwk_key, require, unb64, verify)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def decode_layer(serialized, *, partial=False):
    if "~" not in serialized:
        hdr, body = claims(serialized)
        require("_sd" not in body and "sd_version" not in body.get("seshat", {}), "sd-format")
        return serialized, hdr, body
    token, *disclosures, end = serialized.split("~")
    require(end == "", "sd-format", "expected trailing separator")
    hdr, body = claims(token)
    info, layer = body.get("seshat", {}), body.get("layer")
    digests = body.get("_sd")
    require(isinstance(layer, dict) and body.get("_sd_alg") == "sha-256" and
            info.get("sd_version") == "1" and isinstance(digests, list) and len(digests) > 0 and
            all(isinstance(x, str) and len(unb64(x)) == 32 for x in digests) and len(set(digests)) == len(digests), "sd-format")
    required = info.get("required")
    require(isinstance(required, list) and all(isinstance(x, str) for x in required), "sd-required")
    body, used = deepcopy(body), set()
    for encoded in disclosures:
        d = disclosure_digest(encoded)
        raw = json_loads(unb64(encoded))
        require(d in digests and d not in used and isinstance(raw, list) and len(raw) == 3 and
                isinstance(raw[0], str) and len(unb64(raw[0])) == 16 and isinstance(raw[1], str) and
                raw[1] not in body["layer"] and raw[1] not in {"_sd", "_sd_alg", "...", "credentialStatus"}, "sd-format")
        body["layer"][raw[1]] = raw[2]
        used.add(d)
    require(set(required) <= set(body["layer"]), "sd-required")
    require(partial or len(used) == len(digests), "sd-digests", "missing disclosures")
    return token, hdr, body


def verify_presentation(presentation, *, expected_aud, nonce, now, trusted_issuer_cards=None, max_age=300):
    from .passport import C1, MANDATED, ROLES, VC_TYPE, VC_CONTEXT, archive_key, check_payload_hash, verify_card_signature, _shape
    require(presentation.get("seshat_presentation_version") == "1" and is_did(presentation.get("subject")), "format")
    subject, layers = presentation["subject"], presentation["layers"]
    require(isinstance(expected_aud, str) and bool(nonce) and presentation.get("aud") == expected_aud, "audience")
    require(isinstance(layers, dict) and C1 in layers and set(layers) <= MANDATED.keys(), "holder-key")
    card_token, sep, kb_c1 = layers[C1].rpartition("~")
    require(sep and kb_c1, "holder-key")
    c1_base = card_token.split("~", 1)[0]
    c1 = verify_card_signature(c1_base, subject, check_key_time=True)
    holder_raw = decode_multibase(c1["layer"]["cryptographic_keys"]["verification_key"]["public_key_multibase"], "verification")
    require(jwk_key(presentation["holder_key"]).public_bytes(Encoding.Raw, PublicFormat.Raw) == holder_raw, "holder-key")
    holder = Ed25519PublicKey.from_public_bytes(holder_raw)
    checks = {"audience": "pass", "holder-key": "pass", "passport-hash": "skipped"}
    reports = {}
    for kind, serialized in layers.items():
        raw, sep, kb = serialized.rpartition("~")
        require(sep and kb, "sd-format")
        wire = raw + "~"
        hdr, kb_claims = claims(kb)
        check = "kb-jwt:" + kind
        verify(kb, holder, typ="kb+jwt", check=check)
        iat = kb_claims.get("iat")
        require(kb_claims.get("aud") == expected_aud and kb_claims.get("nonce") == nonce and
                kb_claims.get("sd_hash") == b64(hashlib.sha256(wire.encode("ascii")).digest()) and
                type(iat) is int and now - max_age <= iat <= now + 60, check)
        checks[check] = "pass"
        token, header, body = decode_layer(wire if "~" in raw or "_sd" in claims(raw)[1] else raw, partial=True)
        oap, issuer = body["seshat"], body["iss"]
        require(body.get("sub") == subject and oap.get("layer") == kind and is_did(issuer), "subject-binding")
        require(oap.get("issuer_role") in ROLES, "issuer-role")
        require(all(set(want) <= set(oap.get(k, [])) for k, want in (("type", VC_TYPE), ("context", VC_CONTEXT))), "credential-type")
        card = c1 if issuer == subject else verify_card_signature((trusted_issuer_cards or {}).get(issuer), issuer, check_key_time=True)
        window(body, now)
        verify(token, archive_key(card, header["kid"], at=body["iat"]), typ="JWT")
        require("credentialStatus" not in body, "status-list", "presentation status verification not implemented")
        missing = len(body.get("_sd", [])) - (raw.count("~") if "_sd" in body else 0)
        if missing == 0:
            check_payload_hash(body)
            _shape(body["layer"], kind)
        checks["sd-required:" + kind] = "pass"
        rep = {k: "pass" for k in ("format", "issuer-role", "issuer-key", "signature", "subject-binding",
                                     "validity-window", "credential-type", "issuer-card-source")}
        rep.update({k: "skipped" if missing else "pass" for k in ("layer-hash", "schema", "sd-digests")})
        rep["status-list"] = "skipped"
        reports[kind] = dict(checks=rep, layer=body["layer"], withheld=missing)
    return dict(status="valid-unchecked", checks=checks, layers=reports)
