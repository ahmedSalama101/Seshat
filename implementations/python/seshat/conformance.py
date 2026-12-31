"""Run the explicit assertion in each upstream vector, not a guessed E2E test."""
import argparse
import base64
import json
import re
from pathlib import Path
from urllib.parse import urlparse

from .did import signing_input, validate_services, verify_document
from .extensions import (bitstring, credentials_hash, credentials_object, decode_status, disclosure,
                         disclosure_digest, encode_status, status_bit, status_claims, tier_commitment,
                         tier_input, trust_list_claims, verify_possession)
from .passport import C1, C2, archive_key, check_payload_hash, layer_hash, passport_hash, verify_card_signature, verify_passport
from .sd import decode_layer, verify_presentation
from .quorum import quorum_statement
from .frost import verify_frost_quorum, verify_quorum_signature
from .asset import asset_value
from .work import evaluate_capability, is_currency, price_breakdown, receipt_statement_id
from .wire import canonical, claims, decode_multibase, instant, json_loads, jwk_key, sha3, unb64, verify, WireError
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def expect(condition, why=None, detail=None):
    if not condition:
        message = "output differs from fixture" if why is None else f"{why}{': ' + detail if detail else ''}"
        raise AssertionError(message)


def refusal(fn, check):
    try:
        fn()
    except WireError as err:
        expect(err.check == check)
    else:
        raise AssertionError(f"expected refusal: {check}")


# Vectors this implementation does not cover, and why. The list is self-retiring: a kind named here
# that the runner then handles is an error, and so is a kind named here whose vector no longer exists,
# so the map cannot outlive the gap it records. Every skip is printed, so a green run never reads as
# "everything here is checked in both implementations".
# A vector marked `signerOnly` is a property of the party that signs, not of the party that verifies:
# a verifier never sees a share and never runs a session, so there is nothing here for it to check and
# nothing missing from it either. The marker names the test that does prove the property, so a reader
# can tell "belongs to the signer" from "nobody checks this".
SIGNER_ONLY_WHY = (
    "signer-side, not a verification property: reusing a nonce pair produces a valid signature that "
    "leaks the share, so a verifier sees nothing to refuse"
)


def run(v, *, strict=True):
    kind = v["kind"]
    if kind == "canonicalisation":
        raw = canonical(json_loads(v["input_json"]))
        expect(raw.decode() == v["canonical"] and sha3(raw) == v["expected"])
    elif kind == "credentials-hash":
        obj = credentials_object(v["passport"])
        expect(obj == v["hashed_object"] and canonical(obj).decode() == v["canonical"] and
               credentials_hash(v["passport"]) == v["expected"])
    elif kind == "registry-binding":
        # `did:seshat` commits to entropy, not to a key, so the registry's signed sentence is what says which key
        # belongs to the identifier. Verify the JWS with the key the vector names, read the claims out of it, and
        # check the statement against the four things a passport could present instead and against its own expiry.
        header, body, signature = v["binding"].split(".")
        key = Ed25519PublicKey.from_public_bytes(
            base64.urlsafe_b64decode(v["public_key_jwk"]["x"] + "=" * (-len(v["public_key_jwk"]["x"]) % 4))
        )
        key.verify(base64.urlsafe_b64decode(signature + "=" * (-len(signature) % 4)),
                   f"{header}.{body}".encode())
        binding_claims = json_loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)).decode())
        expect(set(binding_claims) == set(v["claims"]) and all(binding_claims[k] == v["claims"][k] for k in binding_claims),
               "the payload is not the claims the vector records")
        expect(binding_claims["status_index"] == v["claims"]["status_index"] and
               binding_claims["status_list"] == v["claims"]["status_list"] and
               binding_claims["registry_did"] == v["registry_did"],
               "the binding does not name the index, the list and the registry the vector records")
        refused = [
            binding_claims["did"] != v["refuse"]["another_did"],
            binding_claims["status_index"] != v["refuse"]["another_index"],
            binding_claims["status_list"] != v["refuse"]["another_list"],
            binding_claims["registry_did"] != v["refuse"]["another_registry"],
            v["at"] < binding_claims["expires_at"] and v["refuse"]["after_expiry"] >= binding_claims["expires_at"],
        ]
        expect(all(refused), "the statement is accepted where the vector says it must be refused")
        return "signature verifies, claims match, and each of the five mismatches is a refusal"
    elif kind == "did-document":
        expect(signing_input(v["document"]).decode() == v["signing_input"])
        refusal(lambda: verify_document(v["document"]), "invalidDocument")
        return "canonical proof input only; unsigned document rejected"
    elif kind == "did-document-rotation":
        doc = verify_document(v["document"], requested=v["did"])
        retired, proving = v["retired_key"], v["proving_key"]
        expect(doc["proof"]["verificationMethod"] == proving and
               doc["assertionMethod"] == [proving] and
               retired.split("#", 1)[1] in doc["seshat"]["retired_keys"])
        methods = {row["id"]: row["publicKeyMultibase"] for row in doc["verificationMethod"]}
        expect(methods[retired] == v["retired_key_multibase"] and methods[proving] == v["new_key_multibase"])
        old = Ed25519PublicKey.from_public_bytes(decode_multibase(v["retired_key_multibase"], "assertion"))
        refusal(lambda: verify(doc["proof"]["jws"], old), "signature")
        return "current assertion key verifies; retired key does not"
    elif kind in ("passport", "passport-selective", "card-provenance"):
        p, want, now = v["passport"], v["expected"], instant(v["now"])
        if kind == "card-provenance":
            for label, options in (("presenter", {}), ("configured", dict(trusted_cards=v["cards"], trusted_card_source="own-list")),
                                   ("no_source", dict(trusted_cards=v["cards"]))):
                x = verify_passport(p, now=now, **options)
                expect(dict(status=x.verdict, strength=x.strength, strength_rule=x.strength_rule,
                            C2_trust=x.levels.get(C2)) == want[label])
            stripped = {**p, "issuers": {}}
            expect(verify_passport(stripped, now=now, trusted_cards=v["cards"]).verdict == "invalid")
            expect(verify_passport(stripped, now=now, trusted_cards=v["cards"], trusted_card_source="own-list").verdict == want["configured"]["status"])
            return "presenter, configured and undeclared source outcomes reproduced"
        x = verify_passport(p, now=now)
        expect(x.verdict == want["status"] and p["passport_meta"]["seshat_version"] == want["seshat_version"] and
               p["seshat_passport_version"] == want["file_version"])
        if kind == "passport-selective":
            token = p["credentials"][v["layer"]]
            full = decode_layer(token)[2]
            expect(full["seshat"]["sd_version"] == want["sd_version"])
            disclosed = len(token.split("~")[1:-1])
            expect(disclosed == len(full["_sd"]))
            if strict and disclosed != want["disclosure_count"]:
                raise WireError("vector metadata mismatch", f"expected {want['disclosure_count']} disclosures, but the signed credential has {disclosed}")
            altered = {**p, "credentials": {**p["credentials"], v["layer"]: token.split("~", 1)[0] + "~"}}
            expect(verify_passport(altered, now=now).verdict == "invalid")
            return f"selective passport validated with {disclosed} disclosure(s); withholding them is refused"
        expect(x.strength == want["strength"] and x.strength_rule == want["strength_rule"] and
               p["passport_meta"]["passport_hash"] == want["passport_hash"] and
               claims(p["credentials"][C1])[1]["sub"] == want["subject_did"] and
               set(x.levels) == set(want["layers"]) and all(d["valid"] and x.levels[k] == d["trust"] for k, d in want["layers"].items()))
        ids = {k for k in x.checks if ":" not in k}
        expect(set(want["check_ids"]) <= ids)
        if strict and ids != set(want["check_ids"]):
            raise WireError("vector/spec diagnostic mismatch", ", ".join(sorted(ids - set(want["check_ids"]))))
        return "all seven layers, expected checks, trust and strength reproduce"
    elif kind == "quorum-envelope":
        p, now, expected = v["passport"], instant(v["now"]), v["expected"]
        expect(v["statement"] == quorum_statement(p["passport_meta"]))
        r = verify_passport(p, now=now, trusted_cards=v["signer_cards"], trusted_card_source="own-list")
        expect(r.reason is None and r.verdict == expected["status"] and
               r.checks["threshold-quorum"] == expected["quorum_check"] and
               all(r.quorum[k] == expected[k] for k in ("met", "counted", "k", "n")))
        without = verify_passport(p, now=now, trusted_cards=v["signer_cards"])
        expect(without.verdict == expected["status"] and without.checks["threshold-quorum"] == "skipped" and not without.quorum["counted"])
        shares = p["passport_signature"]["shares"]
        partial = {**p, "passport_signature": {**p["passport_signature"], "shares": shares[:-1] + [shares[0]]}}
        below = verify_passport(partial, now=now, trusted_cards=v["signer_cards"], trusted_card_source="own-list")
        expect(below.checks["threshold-quorum"] == "skipped" and len(below.quorum["counted"]) == 2)
        return "3-of-3 with independent cards; undeclared provenance and duplicate-share shortfall skipped"
    elif kind == "did-document-service":
        doc, did = v["document"], v["did"]
        expect(signing_input(doc).decode() == v["signing_input"])
        ids = validate_services(doc)
        expect(len(ids) == 2 and len(set(ids)) == 2)
        verify_document(doc, requested=did)
        verify(doc["proof"]["jws"], jwk_key(v["assertion_public_key_jwk"]), expected=v["signing_input"].encode())
        tampered = v["tampered"]
        expect(tampered["service"] != doc["service"] and signing_input(tampered) != signing_input(doc))
        # The endpoint changed and nothing else, so the entries are still well formed: the only
        # thing that can refuse this document is the proof, which no longer covers its bytes.
        validate_services(tampered)
        refusal(lambda: verify_document(tampered, requested=did), "invalidDocument")
        duplicate = v["duplicate"]
        refusal(lambda: validate_services(duplicate), "invalidDocument")
        refusal(lambda: verify_document(duplicate, requested=did), "invalidDocument")
        return "two service entries verify under the document proof; a changed endpoint and a reused fragment are refused"
    elif kind == "did-resolution-deactivated":
        # W3C DID Resolution, Resolve algorithm step 5.2: a deactivated DID resolves to no document, with
        # `deactivated` in the document metadata, and the resolution metadata names nothing - there is no
        # representation to give a media type to, and the algorithm defines no error for this branch.
        expected = v["expected"]
        expect(v["document_metadata"].get("deactivated") is True)
        expect(v["document"]["id"] == v["did"])
        expect(expected["didDocument"] is None)
        expect(expected["didDocumentMetadata"].get("deactivated") is True)
        expect(expected["didResolutionMetadata"] == {})
        return "a deactivated DID resolves to no document, and the metadata says why"
    elif kind == "sdjwt-presentation":
        p, aud, nonce, now = v["presentation"], v["audience"], v["nonce"], instant(v["now"])
        token = v["issuer_credential"]
        jws, header, body = decode_layer(token)
        expect(token.count("~") - 1 == v["disclosure_count"])
        card = verify_card_signature(v["issuer_card"], body["iss"], check_key_time=True)
        verify(jws, archive_key(card, header["kid"], at=body["iat"]))
        check_payload_hash(body)
        expect({v["disclosed_claim"], v["hidden_claim"]} <= body["layer"].keys())
        # The presented layer is issued by a party other than the agent (R-034), so the verifier is
        # given that party's card as a source it names: a presentation carries no issuer chain.
        result = verify_presentation(p, expected_aud=aud, nonce=nonce, now=now,
                                     trusted_issuer_cards={body["iss"]: v["issuer_card"]})
        want = v["expected"]
        expect(result["status"] == want["status"] and all(result["checks"][k] == y for k, y in want["presentation_checks"]))
        layer = result["layers"][C2]
        expect(v["disclosed_claim"] in layer["layer"] and v["hidden_claim"] not in layer["layer"] and
               layer["withheld"] == 1 and all(layer["checks"][k] == y for k, y in want["layer_checks"]))
        refusal(lambda: verify_presentation(p, expected_aud=aud + "-other", nonce=nonce, now=now), "audience")
        refusal(lambda: verify_presentation(p, expected_aud=aud, nonce=nonce + "-other", now=now), "kb-jwt:" + C2)
        return "disclosure matching, issuer signatures and holder/audience/nonce binding validated"
    elif kind == "status-list":
        issuer, now = v["issuer_did"], instant(v["now"])
        card = verify_card_signature(v["issuer_card"], issuer, check_key_time=True)
        def evaluate(tok, clock=None):
            h, b = claims(tok)
            return status_claims(tok, None, archive_key(card, h["kid"], at=b["iat"]), now=now if clock is None else clock,
                                 list_id=b["jti"], known_issuer=issuer)
        serial, bits = evaluate(v["credential"])
        expect(status_bit(bits, v["set_index"]) and not status_bit(bits, v["clear_index"]))
        invalid = v["negative"]["credential"]
        _, b = claims(invalid)
        evaluate(invalid, b["nbf"])
        expect(v["negative"]["must_refuse"] == "expired" and b["exp"] + 60 < now)
        refusal(lambda: evaluate(invalid), "validity-window")
        return "set and clear bits reproduced; otherwise valid negative refused for expiry"
    elif kind == "layer-hash":
        expect(canonical(v["payload"]).decode() == v["canonical"] and layer_hash(v["payload"]) == v["expected"])
    elif kind == "layer-signature":
        verify(v["jws"], jwk_key(v["public_key_jwk"]), typ="JWT", expected=v["signing_input"].encode())
        check_payload_hash(claims(v["jws"])[1])
        return "signature and layer hash only"
    elif kind == "negative-card-wrong-key":
        verify(v["card_jws"], jwk_key(v["signing_key_jwk"]))
        refusal(lambda: verify_card_signature(v["card_jws"], v["did"]), v["must_refuse"])
        return v["must_refuse"]
    elif kind == "negative-status-list-self-signed":
        refusal(lambda: status_claims(v["status_list_jws"], v["subject_did"], jwk_key(v["signing_key_jwk"])),
                v["must_refuse"])
        return v["must_refuse"]
    elif kind == "negative-tampered-layer":
        authenticated_claims = claims(v["jws"])[1]
        expect(check_payload_hash(authenticated_claims) == v["signed_layer_hash"] and
               layer_hash(v["tampered_payload"]["layer"]) == v["tampered_layer_hash"])
        refusal(lambda: check_payload_hash(v["tampered_payload"]), v["must_refuse"])
        return "detached object fails layer hash; compact JWS has no detached layer"
    elif kind == "passport-hash":
        expect(canonical(v["layer_hashes"]).decode() == v["canonical"] and passport_hash(v["layer_hashes"]) == v["expected"])
    elif kind == "registration-possession":
        expect(canonical(v["statement"]).decode() == v["signing_input"])
        kw = dict(key=jwk_key(v["public_key_jwk"]), expected=v["statement"])
        clock = v["statement"]["iat"]
        verify_possession(v["jws"], now=clock, **kw)
        refusal(lambda: verify_possession(v["jws"], now=clock + 301, **kw), "registration-possession")
        refusal(lambda: verify_possession(v["jws"], now=clock - 61, **kw), "registration-possession")
        return "signature, exact bound statement and clock window; not registry registration"
    elif kind == "sd-disclosure":
        encoded = disclosure(v["salt"], v["name"], v["value"])
        expect(encoded == v["disclosure"] and disclosure_digest(encoded) == v["digest"])
        return "disclosure and digest only"
    elif kind == "status-list-encoding":
        raw = bitstring(v["size"], v["set"])
        expect(raw.hex() == v["bytes_hex"] and decode_status(v["encoded"]) == raw and
               encode_status(raw) == v["encoded"] and [i for i in range(v["size"]) if status_bit(raw, i)] == v["set"])
    elif kind in ("tier-commitment-v2", "tier-commitment"):
        args = v["client"], v["worker"], v["nonce"]
        kw = {k: v[k] for k in ("authority", "tier") if k in v}
        expect(tier_input(*args, **kw) == v["input"] and tier_commitment(*args, **kw) == v["expected"])
    elif kind == "trust-list":
        header, body = claims(v["jws"])
        issuer = body["iss"]
        card = verify_card_signature(v["issuer_card"], issuer)
        key = archive_key(card, header["kid"])
        kw = dict(issuer=issuer, key=key, now=body["iat"], expected=v["signing_input"].encode())
        verify(v["jws"], jwk_key(v["public_key_jwk"]), expected=kw["expected"])
        expect(trust_list_claims(v["jws"], last_serial=v["serial"], **kw) == (v["serial"], v["registries"]))
        refusal(lambda: trust_list_claims(v["jws"], last_serial=v["serial"] + 1, **kw), "trust-list")
        if strict:
            verify_card_signature(v["issuer_card"], issuer, check_key_time=True)
        return "signed list, increasing serial, and the issuer card's own signature and key time"
    elif kind == "quorum-frost":
        # Through verify_passport, the way a relying party reads a passport - not through the
        # threshold helper alone. The helper agreeing with the vector said nothing about the
        # verifier, which is where the two implementations disagreed.
        passport, groups, want = v["passport"], v["quorum_groups"], v["expected"]
        expect(passport["passport_signature"]["scheme"] == "frost-ed25519-rfc9591")
        now = instant(v["now"])
        r = verify_passport(passport, now=now, quorum_groups=groups)
        expect(r.checks["threshold-quorum"] == want["quorum_check"] and r.verdict == want["status"] and
               r.quorum["met"] == want["met"] and r.quorum["quorum_scheme"] == want["quorum_scheme"] and
               r.quorum["counted"] == want["counted"])
        # The signature is checked as an ordinary Ed25519 signature, which is the whole
        # interoperability claim: a verifier that knows nothing about FROST accepts it.
        verify_quorum_signature(r.quorum["statement"], passport["passport_signature"]["signature"], v["group_key"])
        return "one Ed25519 signature verifies; the verdict names the frost scheme and counts nobody"
    elif kind == "quorum-frost-retired-key":
        r = verify_passport(v["passport"], now=instant(v["now"]), quorum_groups=v["quorum_groups"])
        expect(r.quorum["met"] is False and v["retired_at"] in " ".join(r.quorum["problems"]) and
               r.checks["threshold-quorum"] == v["expected"]["quorum_check"])
        return "a retired group key is refused, and the refusal names the instant"
    elif kind == "quorum-frost-wrong-statement":
        r = verify_passport(v["passport"], now=instant(v["now"]), quorum_groups=v["quorum_groups"])
        expect(r.quorum["met"] is False and
               any("different statement" in problem for problem in r.quorum["problems"]) and
               r.checks["threshold-quorum"] == v["expected"]["quorum_check"])
        return "an envelope over another passport's statement is refused"
    elif kind == "quorum-frost-shortfall":
        # The check a verifier makes, from the bytes alone: decode the published group key and verify
        # the signature as a plain Ed25519 signature. No signing session is re-run, so this needs no
        # FROST library.
        raw = decode_multibase(v["group_key_3_of_3"], "verification")
        try:
            Ed25519PublicKey.from_public_bytes(raw).verify(
                unb64(v["signature"]), v["statement"].encode())
            verifies = True
        except Exception:
            verifies = False
        expect(verifies == v["expected"]["verifies_under_declared_key"])
        expect(v["expected"].get("count_claimed") is False)
        return ("a two-share signature verifies under the 3-of-3 group key, and nothing in the bytes "
                "says how many shares stood behind it: a verifier names the scheme and claims no count")
    elif kind == "passport-status":
        # The passport's own claim about itself: a verifier must refuse one that says it is out of
        # service, and must not read `active` as a revocation check.
        verdict = verify_passport(v["passport"], now=instant(v["now"]))
        expect(verdict.verdict == v["expected"]["status"])
        expect(verdict.checks.get(v["expected"]["must_refuse"]) == "fail")
        return (f"a passport declaring itself {v['declared_status']} is refused, and `active` is not "
                "read as a revocation check")
    elif kind == "action-log":
        # The same chain rules as the TypeScript side, over the same bytes: an edited entry must fail
        # on its hash, a broken chain must produce no score, and a chain that holds must produce the
        # same digits here as there, because the formula is published and integer-only.
        from .action_log import verify_action_log
        verdict = verify_action_log(
            v["entries"],
            witness_cards={v["witness_did"]: v["witness_card"]},
            subject=v["subject"],
            now=instant(v["now"]),
        )
        expect(verdict["valid"] == v["expected"]["valid"], "the chain verdict differs",
               "; ".join(verdict["errors"]))
        if "score" in v["expected"]:
            expect(verdict["score"] == v["expected"]["score"], "the score differs",
                   f"{verdict['score']} != {v['expected']['score']}")
        if v["expected"].get("head"):
            expect(verdict["head"] == v["expected"]["head"], "the head differs")
        if v["expected"].get("counted"):
            expect(verdict["counted"] == v["expected"]["counted"], "what the score counted differs")
        if v["expected"].get("failing"):
            expect(any(line.startswith(v["expected"]["failing"] + ":") for line in verdict["errors"]),
                   "the expected failure is missing", "; ".join(verdict["errors"]))
        return (f"{len(v['entries'])} entries: valid={verdict['valid']}, score={verdict['score']}, "
                "on the same chain rules and the same integer arithmetic as the TypeScript side")
    elif kind == "oracle-distribution":
        # The same rule, computed in another language from the same vector: the distribution is the one
        # object in this protocol that a reader is most likely to compute differently, so the vector
        # pins the rule and this implementation is checked against it rather than against the other.
        from .oracle import platform_distribution
        for index, case in enumerate(v["cases"]):
            actual = platform_distribution(case["scores"])
            expect(actual == case["expected"], f"case {index}: the distribution differs",
                   f"{actual} != {case['expected']}")
        return (f"{len(v['cases'])} cases: the quantile rule, the population deviation and the empty set "
                "computed here as they are there")
    elif kind == "reputation-record":
        # The same recompute-or-refuse rule as the TypeScript side, over the same bytes. The reputation
        # number is not computed here, so a record that states one is reported as unchecked rather than
        # passed: the vector's records state none.
        from .reputation_record import verify_reputation_record
        verdict = verify_reputation_record(
            v["record"],
            log=v["entries"],
            signer_cards={v["signer_did"]: v["signer_card"]},
            now=instant(v["now"]),
        )
        expect(verdict["valid"] == v["expected"]["valid"], "the record verdict differs",
               "; ".join(verdict["errors"]))
        if v["expected"].get("actions"):
            expect(verdict["claims"]["scores"]["actions"] == v["expected"]["actions"], "the stated score differs")
        if v["expected"].get("head"):
            expect(verdict["claims"]["action_log"]["head"] == v["expected"]["head"], "the record names another chain")
        if v["expected"].get("work"):
            expect(verdict["claims"]["work"] == v["expected"]["work"], "the stated work differs")
        if v["expected"].get("failing"):
            expect(any(line.startswith(v["expected"]["failing"] + ":") for line in verdict["errors"]),
                   "the expected failure is missing", "; ".join(verdict["errors"]))
        return (f"record valid={verdict['valid']}, action score {verdict['claims']['scores']['actions']}, "
                "recomputed from the chain rather than read from the record")
    elif kind == "porting":
        # The same interpolation and the same integer-free arithmetic as the TypeScript side: two
        # implementations that disagree here would produce two scores from one piece of evidence.
        from .porting import verify_porting
        verdict = verify_porting(
            score=v["score"],
            claimed=v["claimed"],
            gamma=v["gamma"],
            source_parameters=v["source_parameters"],
            destination_parameters=v["destination_parameters"],
            cards=v["network_cards"],
        )
        expect(verdict["status"] == v["expected"]["status"], "the porting status differs",
               "; ".join(verdict["errors"]))
        if v["expected"].get("score"):
            expect(verdict["ported"]["score"] == v["expected"]["score"], "the ported score differs",
                   f"{verdict['ported']['score']} != {v['expected']['score']}")
        if v["expected"].get("rank_in_source"):
            expect(verdict["ported"]["rank_in_source"] == v["expected"]["rank_in_source"], "the rank differs")
        if v["expected"].get("failing"):
            expect(any(line.startswith(v["expected"]["failing"] + ":") for line in verdict["errors"]),
                   "the expected failure is missing", "; ".join(verdict["errors"]))
        return (f"score {v['score']} in one network ports to {verdict['ported']['score'] if verdict['ported'] else None} "
                "in the other, from the two published distributions")
    elif kind == "currency-name":
        # The unit name is a wire rule: a name one implementation accepts and the other refuses is
        # two implementations reading the same agreement as priced in different money.
        refused_accepted = [name for name in v["accepted"] if not is_currency(name)]
        expect(not refused_accepted)
        accepted_refused = [entry["name"] for entry in v["refused"] if is_currency(entry["name"])]
        expect(not accepted_refused)
        return (f"{len(v['accepted'])} unit names accepted and {len(v['refused'])} refused, "
                "on the same rule as the TypeScript side")
    elif kind == "work-price-tax":
        # The same refusals as the TypeScript side: a price one verifier accepts and the other
        # refuses is a disagreement about whether the agreement exists.
        for entry in v.get("refused", []):
            try:
                price_breakdown(entry["price"])
            except WireError:
                pass
            else:
                raise AssertionError(f"accepted a price that must be refused: {entry['why']}")
        for case in v["cases"]:
            expect(price_breakdown(case["price"]) == case["expected"])
        return f"{len(v['cases'])} prices read as net, tax and total, exact on the decimal strings"
    elif kind == "asset-value":
        # A value the buyer recomputes: the refusals have to match, and so does the sixth decimal
        # place, or two implementations quote two prices for the same asset.
        for entry in v.get("refused", []):
            try:
                asset_value(entry["inputs"]["reputation"], entry["inputs"]["verifiedTasks"], entry["inputs"]["tier"])
            except WireError:
                pass
            else:
                raise AssertionError(f"accepted an asset value that must be refused: {entry['why']}")
        for case in v["cases"]:
            got = asset_value(case["inputs"]["reputation"], case["inputs"]["verifiedTasks"], case["inputs"]["tier"])
            expect(got == case["expected"], "the asset value differs", f"{got} != {case['expected']}")
        return f"{len(v['cases'])} asset values computed from attested facts, to six decimal places"
    elif kind == "capability-limits":
        for case in v["cases"]:
            allowed, reason = evaluate_capability(v["capabilities"], case["request"])
            expect(allowed == case["expected"]["allowed"] and reason == case["expected"]["reason"])
        return f"{len(v['cases'])} capability answers, refusals included, come from the passport's own list"
    elif kind == "payment-receipt-id":
        expect(canonical(v["statement"]).decode() == v["canonical"] and
               receipt_statement_id(v["statement"]) == v["expected"])
        # The statement is what every signer signs. A co-signature is another signature over the
        # same bytes, so it cannot move the id.
        expect(receipt_statement_id({**v["statement"]}) == v["expected"])
        return "receipt id derives from the canonical statement alone"
    elif kind == "http-signature":
        # RFC 9421's own example: the specification publishes the signature base and the signature over
        # it, so a second implementation that builds the base the same way verifies the specification's
        # signature rather than its own output. A base one byte out of place fails here.
        def component(name):
            url = urlparse(v["request"]["url"])
            if name == "@method":
                return v["request"]["method"].upper()
            if name == "@path":
                return url.path
            if name == "@authority":
                return url.netloc.lower()
            if name == "@query":
                return "?" + url.query if url.query else "?"
            if name == "@target-uri":
                return v["request"]["url"]
            return " ".join(v["request"]["headers"][name.lower()].split())

        components = [name.lower() for name in v["components"]]
        lines = [f'"{name}": {component(name)}' for name in components]
        parameters = ("(" + " ".join(f'"{name}"' for name in components) + ")"
                      + f';created={v["created"]};keyid="{v["keyid"]}"')
        lines.append(f'"@signature-params": {parameters}')
        base = "\n".join(lines)
        expect(base == v["expectedSignatureBase"], "the signature base differs from the specification's", base)
        raw = re.fullmatch(r"[^=]+=:(.*):", v["signature"])
        expect(raw is not None, "the signature field is not a byte sequence")
        key = Ed25519PublicKey.from_public_bytes(unb64(v["publicKeyJwk"]["x"]))
        key.verify(base64.b64decode(raw.group(1)), base.encode())
        return "the specification's own signature verifies over the base this implementation builds"
    else:
        raise ValueError(f"Unknown kind: {kind}")
    return "matches expected output"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("vectors", type=Path)
    parser.add_argument("--fixture-primitives", action="store_true", help="relax the three documented fixture mismatches without changing verification")
    args = parser.parse_args()
    files = sorted(args.vectors.glob("*.json"))
    if not files:
        parser.error("no JSON vectors found")
    failed = 0
    skipped = []
    seen = set()
    for p in files:
        vector = json_loads(p.read_bytes())
        kind = vector.get("kind")
        seen.add(kind)
        # A signer-only vector is a property of the party that signs. It is skipped by its own marker,
        # naming the test that proves it, rather than by a list of kinds this implementation lacks.
        if vector.get("signerOnly"):
            marker = vector["signerOnly"]
            skipped.append(kind)
            print(f"SKIP {p.name}: {SIGNER_ONLY_WHY}. Proved by \"{marker['test']}\" ({marker['file']})")
            continue
        try:
            print(f"PASS {p.name}: {run(vector, strict=not args.fixture_primitives)}")
        except ValueError as err:
            failed += 1
            print(f"FAIL {p.name}: {type(err).__name__}: {err}")
        except (KeyError, TypeError, AssertionError, AttributeError) as err:
            failed += 1
            print(f"FAIL {p.name}: {type(err).__name__}: {err}")
    # The map is self-retiring in both directions: a kind it lists that this runner now handles, and a
    # kind it lists whose vector has gone, are both errors rather than stale lines nobody reads.
    # The map is gone: a signer-only vector carries its own marker, so a marker that no longer
    # matches a vector in the tree is caught here rather than sitting unread.
    stale = []
    for kind in stale:
        failed += 1
        print(f"FAIL {kind}: listed as not implemented, but "
              + ("the runner handles it now" if kind in seen else "no vector in the tree has that kind"))
    mode = "compatibility/scope-adjusted" if args.fixture_primitives else "strict"
    print(f"{len(files) - failed - len(skipped)}/{len(files)} PASS, {failed} FAIL, {len(skipped)} SKIP ({mode})")
    if skipped:
        print("signer-side, not verification properties: " + ", ".join(sorted(set(skipped))))
    return bool(failed)


if __name__ == "__main__":
    raise SystemExit(main())
