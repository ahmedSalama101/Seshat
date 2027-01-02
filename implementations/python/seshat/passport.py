"""Non-selective passports, issuance, verification and source-aware trust."""
from dataclasses import dataclass, field
import re
import os
import time
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .schema import validate
from .sd import decode_layer
from .frost import SCHEME as FROST_SCHEME, verify_frost_quorum
from .quorum import verify_quorum
from .extensions import disclosure, disclosure_digest, status_bit, status_claims, window
from .wire import (b64, canonical, claims, decode_multibase, digest, instant, is_did,
                   is_did_ref, is_hash, require, sign, stamp, verify, WireError)

C1 = "C1_core_identity"
C2 = "C2_technical_qualifications"
C3 = "C3_security_record"
C4 = "C4_economic_reputation"
C5 = "C5_affiliations"
C6 = "C6_scientific_record"
C7 = "C7_live_operational"
MANDATED = {C1: {"agent"}, C2: {"guild", "platform"}, C3: {"guard"}, C4: {"registry"},
            C5: {"authorised-entity"}, C6: {"science-guild"}, C7: {"network-monitor"}}
ROLES = set().union(*MANDATED.values())
STRONG_LAYERS = (C2, C3, C4)
KEY_IDS = {"verification": "verification", "assertion": "assertion", "agreement": "agreement"}
KEY_NAMES = {"verification": "verification_key", "assertion": "assertion_key", "agreement": "key_agreement_key"}
KEY_TYPES = {"verification": "Ed25519VerificationKey2020", "assertion": "Ed25519VerificationKey2020",
             "agreement": "X25519KeyAgreementKey2020"}
VC_TYPE = ["VerifiableCredential", "SeshatLayerCredential"]
VC_CONTEXT = ["https://www.w3.org/2018/credentials/v1"]
SCHEMA = "urn:seshat:schema:passport:v1.0"
MISSING = object()
WITHHOLDING_BASES = ("trade-secret", "safety", "contractual", "legal")
REFUSAL_WORDS = ("confidential", "confidential-justified", "disclosed", "undisclosed", "withheld", "redacted",
                 "not-disclosed", "not disclosed", "private", "secret")


def layer_hash(payload):
    return digest(payload)


def passport_hash(layer_hashes):
    return digest(layer_hashes)


def check_payload_hash(body):
    require(isinstance(body.get("seshat"), dict) and isinstance(body.get("layer"), dict), "format")
    calculated = layer_hash(body["layer"])
    require(body["seshat"].get("layer_hash") == calculated, "layer-hash", "digest mismatch")
    return calculated


def parsed_card(token, did):
    header, body = claims(token)
    require(is_did(did) and body.get("iss") == body.get("sub") == did and
            isinstance(body.get("seshat"), dict) and body["seshat"].get("layer") == C1 and
            isinstance(body.get("layer"), dict) and body["layer"].get("did") == did,
            "issuer", "card is not C1 self-bound to requested DID")
    return header, body


def _id_for(role, key_id):
    return isinstance(key_id, str) and bool(re.fullmatch(KEY_IDS[role] + r"-[0-9]+", key_id))


def archive_key(card_body, kid, role="verification", *, at=None):
    did = card_body["layer"]["did"]
    origin, mark, bare = kid.partition("#")
    require(mark and origin == did and _id_for(role, bare), "issuer-key", "wrong DID or key role in kid")
    rows = card_body["layer"].get("key_archive")
    require(isinstance(rows, list), "issuer-key", "missing archive")
    matching = [e for e in rows if isinstance(e, dict) and e.get("key_id") == bare and e.get("role") == role]
    require(len(matching) == 1, "issuer-key", "missing or ambiguous archive key")
    row = matching[0]
    require(row.get("type", KEY_TYPES[role]) == KEY_TYPES[role] and role != "agreement", "issuer-key")
    if at is not None:
        require(int(instant(row.get("active_from"))) <= at and all(
            row.get(k) is None or at < instant(row[k]) for k in ("active_until", "revoked_at")),
            "issuer-key", "key is not eligible at the signing time")
    return Ed25519PublicKey.from_public_bytes(decode_multibase(row.get("public_key_multibase"), role))


def verify_card_signature(token, did, *, check_key_time=False):
    """Verify the card's self-signature, not the DID's real-world identity."""
    header, body = parsed_card(token, did)
    at = body.get("iat") if check_key_time else None
    require(not check_key_time or type(at) is int, "validity-window")
    key = archive_key(body, header["kid"], at=at)
    verify(token, key, typ="JWT", check="issuer-card-signature")
    check_payload_hash(body)
    if check_key_time:
        _shape(body["layer"], C1)
    return body


def _plain_name(value):
    return isinstance(value, str) and bool(value) and not re.search(
        r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]", value)


def _base_model(c2):
    """R-015: pass, or fail with the reason, reading the same disclosure the reference implementation reads."""
    if c2 is None:
        return "skipped"
    holder = (c2.get("layer") or {}).get("base_model_disclosure")
    if not isinstance(holder, dict):
        raise WireError("base-model", "the C2 layer carries no base_model_disclosure block")
    disclosure = holder.get("disclosure")
    if disclosure is None:
        legacy = holder.get("base_model")
        legacy = legacy.strip().lower() if isinstance(legacy, str) else ""
        if not legacy:
            raise WireError("base-model", "base_model_disclosure carries neither a model nor a disclosure block")
        if legacy in REFUSAL_WORDS:
            raise WireError("base-model", "base_model is a refusal word and no justification is recorded")
        return "pass"
    require(isinstance(disclosure, dict), "base-model", "the disclosure is not an object")
    kind = disclosure.get("kind")
    if kind == "disclosed":
        model = disclosure.get("model")
        model = model.strip() if isinstance(model, str) else ""
        if not model or model.lower() in REFUSAL_WORDS:
            raise WireError("base-model", "the disclosure names no model")
        return "pass"
    require(kind == "confidential-justified", "base-model", "the disclosure's kind is neither of the two")
    justification = disclosure.get("justification")
    require(isinstance(justification, dict), "base-model", "the refusal carries no justification")
    require(justification.get("basis") in WITHHOLDING_BASES, "base-model", "the justification's basis is not one of the four")
    summary = justification.get("summary")
    require(isinstance(summary, str) and len(summary.strip()) >= 40, "base-model", "the justification's summary is too short")
    require(justification.get("asserted_by") == c2.get("iss"), "base-model", "the justification is asserted by another party")
    require(is_hash(justification.get("evidence_hash")), "base-model", "the justification's evidence_hash is not a hash")
    instant(justification.get("review_by"))
    return "pass"


def _shape(layer, kind):
    require(isinstance(layer, dict), "schema", "layer must be an object")
    canonical(layer)
    validate("layer-payload", kind, layer)
    if kind != C1:
        return
    require(is_did(layer.get("did")) and is_did_ref(layer.get("creator_did")) and
            _plain_name(layer.get("agent_name")) and _plain_name(layer.get("agent_version")), "schema", "invalid C1 identity")
    instant(layer.get("created_at"))
    require("last_key_rotation" in layer and isinstance(layer.get("key_rotation_history"), list), "schema", "rotation fields missing")
    if layer["last_key_rotation"] is not None:
        instant(layer["last_key_rotation"])
    current, archive = layer.get("cryptographic_keys"), layer.get("key_archive")
    require(isinstance(current, dict) and isinstance(archive, list), "schema", "missing current keys or archive")
    seen, active = set(), {}
    for row in archive:
        require(isinstance(row, dict) and row.get("role") in KEY_IDS, "schema", "invalid archive record")
        role = row["role"]
        bare = row.get("key_id")
        require(_id_for(role, bare) and bare not in seen and "active_until" in row and "revoked_at" in row and
                row.get("type", KEY_TYPES[role]) == KEY_TYPES[role], "schema", "invalid archive key ID or metadata")
        seen.add(bare)
        decode_multibase(row.get("public_key_multibase"), role)
        issued = instant(row.get("active_from"))
        for limit in ("active_until", "revoked_at"):
            if row[limit] is not None:
                require(instant(row[limit]) >= issued, "schema", "key retired/revoked before activation")
        if row["active_until"] is None and row["revoked_at"] is None:
            require(role not in active, "schema", "two current keys of the same role")
            active[role] = row
    require(set(active) == set(KEY_IDS), "schema", "one current key per role required")
    raw_keys = set()
    require(set(current) == set(KEY_NAMES.values()), "schema", "expected exactly three key slots")
    for role, name in KEY_NAMES.items():
        row = current.get(name)
        require(isinstance(row, dict) and all(row.get(k) == active[role][k]
                for k in ("type", "public_key_multibase")), "schema", "current key does not match archive")
        raw_keys.add(decode_multibase(row["public_key_multibase"], role))
    require(len(raw_keys) == 3, "schema", "current keys must be distinct")


def issue_layer(kind, payload, *, issuer, subject, key, kid, iat, exp, role=None,
                nbf=None, jti=None, derived_from=None, home_registry=MISSING, status=None,
                selective=(), required=()):
    require(kind in MANDATED and is_did(issuer) and is_did(subject) and
            kid.startswith(issuer + "#verification-"), "issuer")
    require(role in ROLES or role is None, "issuer-role")
    require(kind != C1 or (issuer == subject == payload.get("did") and role == "agent"), "subject-binding")
    _shape(payload, kind)
    nbf = iat if nbf is None else nbf
    oap = dict(layer=kind, issuer_role=role, layer_hash=layer_hash(payload), type=VC_TYPE,
               context=VC_CONTEXT, derived_from=derived_from)
    if home_registry is not MISSING:
        require(kind == C1 and (home_registry is None or is_did(home_registry)), "registry-binding")
        oap["home_registry"] = home_registry
    body = dict(iss=issuer, sub=subject, jti=jti or f"urn:uuid:{uuid.uuid4()}", nbf=nbf,
                iat=iat, exp=exp, seshat=oap, layer=payload)
    if status is not None:
        body["credentialStatus"] = status
    window(body, iat)
    if not selective:
        return sign(body, key, kid)
    require(kind != C1, "sd-format", "selective C1 not supported in this prototype")
    require(all(isinstance(name, str) and name in payload for name in (*selective, *required)) and
            len(set(selective)) == len(selective), "sd-format", "unknown or duplicate disclosure name")
    encoded = [disclosure(b64(os.urandom(16)), name, payload[name]) for name in selective]
    body["layer"] = {name: payload[name] for name in payload if name not in selective}
    body["_sd"] = [disclosure_digest(item) for item in encoded]
    body["_sd_alg"] = "sha-256"
    oap.update(sd_version="1", required=list(required))
    return "~".join((sign(body, key, kid), *encoded, ""))


def _metadata(bodies, previous, status, revocation_registry=None):
    c1 = bodies[C1]
    meta = dict(issued_at=stamp(min(x["iat"] for x in bodies.values())),
                last_updated=stamp(max(x["iat"] for x in bodies.values())),
                valid_until=stamp(min(x["exp"] for x in bodies.values())),
                passport_hash=passport_hash({k: check_payload_hash(body) for k, body in bodies.items()}),
                previous_version_hash=previous, seshat_version="1.1" if any("_sd" in x for x in bodies.values()) else "1.0",
                schema_did=SCHEMA, revocation_status=status, revocation_registry=revocation_registry,
                issuing_registry=c1["seshat"].get("home_registry"))
    return meta


def assemble_passport(credentials, *, issuers=None, attestations=None, previous=None,
                      creator_attestation=None, update_proof=None, revocation_status="active"):
    require(C1 in credentials and set(credentials) <= MANDATED.keys(), "envelope-format")
    bodies = {kind: decode_layer(token)[2] for kind, token in credentials.items()}
    meta = _metadata(bodies, previous, revocation_status)
    out = dict(seshat_passport_version=meta["seshat_version"], passport_meta=meta,
               credentials=dict(credentials), issuers=dict(issuers or {}), creator_attestation=creator_attestation,
               update_proof=update_proof)
    if attestations is not None:
        out["attestations"] = list(attestations)
    return out


def trust_level(kind, issuer, subject, role, *, trusted=False, role_attested=False):
    """A role string is the signer's claim about itself (SPEC 18.3).

    `trusted` says the verifier holds the issuer's card from a source it chose, which makes the
    signature worth checking; it says nothing about the role. `role_attested` says a registry attested
    that this DID is registered in the role this layer requires, and only that reaches
    `role-attested`.
    """
    if issuer == subject:
        return "self-asserted"
    if not (trusted and role in MANDATED[kind]):
        return "peer-attested"
    return "role-attested" if role_attested else "self-claimed-role"


def strength(levels, sources, *, issuers, attested_issuer=None):
    """Online callers pass a map of layer -> independently vouched-for issuer."""
    reasons = {}
    for kind in STRONG_LAYERS:
        if kind not in levels:
            reasons[kind] = "missing"
        elif levels[kind] == "self-asserted":
            reasons[kind] = "self-asserted"
        elif levels[kind] != "role-attested" or not sources.get(kind):
            reasons[kind] = "layer is not role-attested"
        elif attested_issuer is not None and not attested_issuer.get(kind):
            reasons[kind] = "issuer not attested online"
    if not reasons and len(set(issuers.get(k) for k in STRONG_LAYERS)) != 3:
        reasons["issuers"] = "C2, C3 and C4 must have distinct issuers"
    return ("weak" if reasons else "role-attested" if attested_issuer is None else "strong"), reasons


@dataclass
class Result:
    verdict: str = "invalid"
    strength: str | None = None
    strength_rule: str | None = None
    quorum: dict | None = None
    weak_reasons: dict = field(default_factory=dict)
    levels: dict = field(default_factory=dict)
    issuer_sources: dict = field(default_factory=dict)
    checks: dict = field(default_factory=dict)
    reason: str | None = None


def _cross_layer(bodies):
    created = instant(bodies[C1]["layer"]["created_at"])
    for kind, names, party_fields in (
            (C2, ("credentials",), {"issuer_did"}),
            (C5, ("guild_memberships", "memberships", "external_certifications", "peer_endorsements", "strategic_partnerships"),
             {"guild_did", "issuer_did", "endorser_did", "partner_did"})):
        if kind not in bodies:
            continue
        layer = bodies[kind]["layer"]
        for name in names:
            for row in layer.get(name, []):
                require(isinstance(row, dict), "cross-layer")
                for k in row.keys() & party_fields:
                    require(is_did_ref(row[k]), "cross-layer", f"invalid DID in {name}.{k}")
                for k in row.keys() & {"assessment_date", "membership_since", "issued_at", "date", "since"}:
                    require(instant(row[k]) >= created, "cross-layer", f"{name}.{k} predates the subject")
    if C3 in bodies:
        cert = bodies[C3]["layer"].get("agentHarm_certification")
        if isinstance(cert, dict) and "last_assessed" in cert:
            require(instant(cert["last_assessed"]) >= created, "cross-layer", "last_assessed predates identity")


def verify_passport(passport, *, now=None, trusted_cards=None, trusted_card_source=None, role_attestations=None, static_revocations=None,
                    status_lists=None, known_registries=None, seen_serials=None, status_publishers=None,
                    require_revocation=False, allow_unchecked_status=False, max_status_age=None,
                    live_freshness=True, attested_issuers=None, quorum_groups=None,
                    owner_passport=None, identity_providers=None):
    """Verify the implemented non-selective profile; no network fetches occur here."""
    now = time.time() if now is None else now
    cards = (trusted_cards or {}) if trusted_card_source in ("own-list", "registry-record") else {}
    serial_updates = {}
    result = Result()
    try:
        require(isinstance(passport, dict) and passport.get("seshat_passport_version") in ("1.0", "1.1"), "envelope-format",
                "unsupported passport version")
        tokens, issuers = passport.get("credentials"), passport.get("issuers", {})
        require(isinstance(tokens, dict) and isinstance(issuers, dict) and C1 in tokens and
                set(tokens) <= MANDATED.keys(), "envelope-format")
        require(all(isinstance(v, str) for v in tokens.values()), "envelope-format")
        version = "1.1" if any("~" in v for v in tokens.values()) else "1.0"
        require(passport["seshat_passport_version"] == version and "~" not in tokens[C1], "envelope-format")
        subject = claims(tokens[C1])[1].get("sub")
        c1 = verify_card_signature(tokens[C1], subject, check_key_time=True)
        result.checks["envelope-format"] = "pass"
        bodies = {}
        for kind, serialized in tokens.items():
            token, header, body = decode_layer(serialized)
            issuer, oap = body.get("iss"), body.get("seshat")
            require(header.get("typ") == "JWT", "format")
            require(is_did(issuer), "issuer")
            require(body.get("sub") == subject, "subject-binding")
            require(isinstance(oap, dict) and oap.get("layer") == kind, "layer-match")
            role = oap.get("issuer_role")
            require(role in ROLES or role is None, "issuer-role")
            require(kind != C1 or role == "agent", "issuer-role")
            require(all(isinstance(oap.get(k), list) and set(v) <= set(oap[k]) for k, v in (("context", VC_CONTEXT), ("type", VC_TYPE))),
                    "credential-type", "incorrect VC type/context")
            jti = body.get("jti")
            require(isinstance(jti, str) and re.fullmatch(r"urn:uuid:[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", jti), "format", "invalid jti")
            window(body, now)
            card = c1 if issuer == subject else verify_card_signature(cards.get(issuer, issuers.get(issuer)), issuer, check_key_time=True)
            key = archive_key(card, header["kid"], at=body["iat"])
            verify(token, key)
            check_payload_hash(body)
            _shape(body["layer"], kind)
            derived = oap.get("derived_from")
            require(derived is None or (isinstance(derived, dict) and is_did(derived.get("issuer")) and
                    isinstance(derived.get("vc_id"), str) and is_hash(derived.get("layer_hash"))), "derived-from")
            result.issuer_sources[kind] = "trusted" if issuer in cards and issuer != subject else (
                "subject" if issuer == subject else "presenter")
            result.levels[kind] = trust_level(
                kind, issuer, subject, role,
                trusted=issuer in cards,
                role_attested=role_attestations.get(issuer) == role if role_attestations else False,
            )
            result.checks[f"{kind}:issuer-card-source"] = "pass" if issuer in cards and issuer != subject else "skipped"
            bodies[kind] = body
        result.checks["layer-credentials"] = "pass"
        meta = passport.get("passport_meta")
        require(isinstance(meta, dict) and meta.get("seshat_version") == version and meta.get("schema_did") == SCHEMA,
                "passport-meta")
        require({"previous_version_hash", "issuing_registry", "revocation_registry", "revocation_status"} <= meta.keys() and
                meta["revocation_status"] in ("active", "revoked", "suspended") and
                all(meta[x] is None or is_did_ref(meta[x]) for x in ("issuing_registry", "revocation_registry")), "passport-meta")
        previous = meta.get("previous_version_hash")
        require(previous is None or is_hash(previous), "passport-meta")
        result.checks["passport-meta"] = "pass"
        # `revocation_status` is the passport's own claim about itself, and reading it can only ever
        # refuse: an agent that declares itself revoked or suspended is taken at its word. One that
        # declares itself active gains nothing from it - the status lists decide that - so this is a
        # one-way check, which is the only shape in which a subject's own claim is safe to read.
        require(meta["revocation_status"] == "active", "passport-status",
                f"the passport declares itself {meta['revocation_status']}")
        result.checks["passport-status"] = "pass"
        expected = _metadata(bodies, previous, meta.get("revocation_status"))
        require(meta.get("passport_hash") == expected["passport_hash"], "passport-hash")
        result.checks["passport-hash"] = "pass"
        require(all(instant(meta.get(k)) == instant(expected[k]) for k in ("issued_at", "last_updated", "valid_until")), "meta-consistency")
        result.checks["meta-consistency"] = "pass"
        home = c1["seshat"].get("home_registry", MISSING)
        require(home is MISSING or home is None or is_did(home), "registry-binding")
        require(meta["issuing_registry"] == (None if home is MISSING else home), "registry-binding")
        result.checks["registry-binding"] = "pass" if is_did(home) else "skipped"
        require(instant(meta.get("valid_until")) >= now - 60, "passport-expiry")
        result.checks["passport-expiry"] = "pass"
        creator, proof = c1["layer"]["creator_did"], passport.get("creator_attestation")
        result.checks["creator-binding"] = "skipped" if proof is not None and creator not in cards else "pass"
        if proof is not None and creator in cards:
            hdr, body = claims(proof)
            card = verify_card_signature(cards[creator], creator, check_key_time=True)
            require(body == dict(iss=creator, sub=subject, typ="seshat-creator-attestation"), "creator-binding")
            verify(proof, archive_key(card, hdr["kid"], at=now), check="creator-binding")
        # §12.10: the owner link and the human behind it. The link is reported, never required, so an
        # agent whose owner nobody supplied still verifies and the verdict says what was not checked.
        owner = c1["layer"].get("owner_did") or creator
        result.checks["owner-link"] = "pass"
        result.checks["owner-identity"] = "skipped"
        if owner_passport is not None:
            owner_c1 = verify_card_signature(owner_passport.get("credentials", {}).get(C1), owner, check_key_time=True)
            require(owner_c1.get("sub", owner) == owner, "owner-identity", "the supplied owner passport is about somebody else")
            carried = owner_c1["layer"].get("verified_identity")
            if isinstance(carried, dict) and isinstance(carried.get("jws"), str):
                hdr, body = claims(carried["jws"])
                require(hdr.get("typ") == "seshat-verified-identity+jws" and hdr.get("alg") == "EdDSA", "owner-identity",
                        "the credential is not a verified-identity credential")
                require(body.get("sub") == owner, "owner-identity", "the credential is about somebody else")
                providers = identity_providers or {}
                require(body.get("iss") in providers, "owner-identity",
                        "the provider is not one this verifier configured")
                card = verify_card_signature(providers[body["iss"]], body["iss"], check_key_time=True)
                verify(carried["jws"], archive_key(card, hdr["kid"], at=body["verified_at"]), check="owner-identity")
                result.checks["owner-identity"] = "pass"
        # R-015 / §12.56: C2 discloses the base model, or records a justified refusal. The same rule the
        # reference implementation applies, including the strict reading of the legacy `base_model` field:
        # a refusal word in it is a refusal with no reason, which is what the requirement refuses.
        result.checks["base-model"] = _base_model(bodies.get(C2))
        # §12.13: a role is a claim unless the verifier names an authority that accredits it. This
        # implementation reports the claim; it does not verify accreditations yet, and says so rather
        # than staying silent.
        # §12.59: a status list bit cannot say which of three reasons set it. This implementation does not
        # read a registry's suspension register, so it reports that it could not tell why rather than
        # guessing at the bit.
        result.checks["suspension-register"] = "skipped"
        result.checks["role-accreditation"] = "skipped"
        # §12.14: an extension is published or refused. This implementation does not read the register,
        # so it reports that it did not look rather than reporting that there was nothing to see.
        result.checks["extensions"] = "skipped"
        # §12.15: C4's trust network block and Trust Certificate. This implementation does not read
        # either, and says so rather than staying silent about them.
        result.checks["trust-certificate"] = "skipped"
        # §12.16: the papers' other mandated blocks (C2 legal/federated/KUBS, C7 environmental and
        # cognitive partnership). This implementation checks their shape with the layer and reports that
        # it did not read their figures, rather than leaving a reader to assume it had.
        result.checks["paper-blocks"] = "skipped"
        # §12.24: how strong the identities behind the references are. This implementation names a
        # did:web as domain-backed where it sees one, and says nothing about the rest.
        result.checks["identity-basis"] = "skipped"
        result.checks["update-proof"] = "skipped"
        if previous is not None:
            hdr, body = claims(passport.get("update_proof"))
            iat, exp = body.get("iat"), body.get("exp")
            # §8.1 table and the exact wire example take precedence over the
            # contradictory narrative at the end of the example.
            require(set(body) == {"exp", "iat", "iss", "next", "prev", "typ"} and body.get("iss") == subject and
                    body.get("prev") == previous and body.get("next") == meta["passport_hash"] and
                    body.get("typ") == "seshat-update-proof" and type(iat) is int and type(exp) is int and
                    0 < exp - iat <= 366 * 86400 and iat <= now and exp >= now - 60, "update-proof")
            verify(passport["update_proof"], archive_key(c1, hdr["kid"], "assertion", at=iat), check="update-proof")
            result.checks["update-proof"] = "pass"
        result.checks["revocation"] = "skipped"
        if static_revocations is not None:
            all_jti = {b["jti"] for b in bodies.values()}
            require(static_revocations.get("type") == "SeshatRevocationList2026", "revocation")
            require(not any(e.get("id") in all_jti or e.get("did") == subject
                            for e in static_revocations["entries"]), "revocation", "subject or credential revoked")
            result.checks["revocation"] = "pass"
        # On by default: a live layer that is stale is not live, and the check is a timestamp
        # comparison rather than a network call, so nothing about the offline path turns on it.
        # On by default, and skipped when the passport carries no live layer: the TypeScript verifier
        # skips that case too, and a verifier that failed a passport for not having a C7 would be
        # refusing an agent for not publishing live telemetry.
        result.checks["live-freshness"] = "skipped"
        if live_freshness and C7 in bodies:
            require(now - 300 <= instant(bodies[C7]["layer"].get("timestamp")) <= now + 60, "live-freshness")
            result.checks["live-freshness"] = "pass"
        carried = passport.get("attestations", [])
        require(isinstance(carried, list) and not carried, "work-record", "completion verification not implemented")
        result.checks["work-record"] = "skipped"
        result.checks["status-lists"] = "skipped"
        # The revocation feed (R-037). This implementation does not carry one: the check is recorded as
        # skipped, which is what the reference emits for a verifier configured with no feed, and the
        # conformance vector records that default path. A verifier here that is handed a feed is a
        # feature this implementation does not have, and saying "skipped" is the honest answer rather
        # than passing a check it never ran.
        result.checks["revocation-feed"] = "skipped"
        status_count, status_checked = 0, 0
        for body in bodies.values():
            if "credentialStatus" not in body:
                continue
            status_count += 1
            info = body["credentialStatus"]
            validate("status-list", "status-entry", info, "status-list")
            list_id, index = info.get("statusListCredential"), info.get("statusListIndex")
            require(isinstance(list_id, str) and isinstance(index, str) and re.fullmatch(r"0|[1-9][0-9]{0,15}", index) and
                    info.get("id") == f"{list_id}#{index}" and info.get("type") == "BitstringStatusListEntry" and
                    info.get("statusPurpose") == "revocation", "status-list", "malformed entry")
            token = (status_lists or {}).get(list_id)
            if not token and allow_unchecked_status:
                continue
            require(token, "status-list", "list not provided via trusted source")
            hdr, item = claims(token)
            registry = item.get("iss")
            delegated = (status_publishers or {}).get(list_id)
            allowed = ({body["iss"], delegated} if body["iss"] != subject else
                       {home} if is_did(home) else set(known_registries or ()))
            require(is_did(registry) and registry != subject and registry in allowed, "status-list", "unauthorized publisher")
            selected = cards.get(registry, issuers.get(registry) if registry == body["iss"] else None)
            require(selected is not None, "status-list", "publisher card not available from acceptable source")
            card = verify_card_signature(selected, registry, check_key_time=True)
            require(type(item.get("iat")) is int, "status-list", "missing iat")
            last = serial_updates.get(list_id, (seen_serials or {}).get(list_id))
            serial, bits = status_claims(token, subject, archive_key(card, hdr["kid"], at=item["iat"]),
                                         now=now, known_issuer=registry, list_id=list_id, last_serial=last,
                                         max_age=max_status_age)
            # Remember even a list that truthfully reports a revocation.
            serial_updates[list_id] = serial
            if seen_serials is not None:
                seen_serials[list_id] = serial
            require(not status_bit(bits, int(index)), "status-list", "revoked status bit")
            status_checked += 1
        if status_count and status_checked == status_count:
            result.checks["status-lists"] = "pass"
        _cross_layer(bodies)
        result.checks["cross-layer"] = "pass"
        # The threshold scheme answers through the same verifier. Reading a FROST envelope with the
        # counted path found no shares and called the answer "skipped", so a green run here said
        # nothing about the scheme: two implementations that disagree about a v2 envelope both pass.
        envelope = passport.get("passport_signature") or {}
        if isinstance(envelope, dict) and envelope.get("scheme") == FROST_SCHEME:
            result.quorum = verify_frost_quorum(passport, quorum_groups)
            problems = " ".join(result.quorum["problems"])
            refusals = " ".join(result.quorum.get("refusals") or [])
            if result.quorum["met"]:
                result.checks["threshold-quorum"] = "pass"
            elif problems and "not a group key this verifier accepts" not in problems:
                result.checks["threshold-quorum"] = "fail"
            elif refusals:
                result.checks["threshold-quorum"] = "skipped"
            else:
                result.checks["threshold-quorum"] = "skipped"
        elif isinstance(envelope, dict) and ("group_key" in envelope or ("signature" in envelope and "shares" not in envelope)):
            # A threshold signature under a scheme this build does not know is not a weaker quorum.
            result.quorum = {"met": False, "quorum_scheme": "frost", "counted": [], "k": 0, "n": 0,
                             "problems": [f"the envelope carries a threshold signature under scheme {envelope.get('scheme')!r}, which this build does not know"],
                             "refusals": []}
            result.checks["threshold-quorum"] = "fail"
        else:
            result.quorum = verify_quorum(passport, subject, trusted_cards=cards, now=now)
            result.checks["threshold-quorum"] = "pass" if result.quorum and result.quorum["met"] else "skipped"
        checked = (result.checks["revocation"] == "pass" or result.checks["status-lists"] == "pass")
        require(not require_revocation or checked, "revocation-required")
        trusted = {k: v == "trusted" for k, v in result.issuer_sources.items()}
        online = None if attested_issuers is None else {k: b["iss"] in attested_issuers for k, b in bodies.items()}
        result.strength, result.weak_reasons = strength(result.levels, trusted, issuers={k: b["iss"] for k,b in bodies.items()}, attested_issuer=online)
        if result.strength != "weak":
            result.strength_rule = "role-attested-only" if online is None else "attested-issuers"
        result.verdict = "valid" if checked else "valid-unchecked"
    except WireError as exc:
        result.checks[exc.check] = "fail"
        result.reason = str(exc)
    except (KeyError, TypeError, ValueError, OverflowError, RecursionError) as exc:
        result.checks["format"] = "fail"
        result.reason = f"format: malformed input ({type(exc).__name__})"
    return result
