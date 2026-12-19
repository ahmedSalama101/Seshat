"""Local DID creation, rotation, signed documents, and source-based resolution."""
import copy
from dataclasses import dataclass
import os
from pathlib import Path
import time
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .passport import C1, KEY_IDS, KEY_NAMES, KEY_TYPES, MISSING, issue_layer, verify_card_signature, _id_for
from .wire import canonical, decode_multibase, instant, is_did, is_did_ref, json_loads, multibase, require, sha3, sign, stamp, verify, WireError

CONTEXT = ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/suites/ed25519-2020/v1",
           "https://w3id.org/security/suites/x25519-2020/v1"]
REL = {"verification": "authentication", "assertion": "assertionMethod", "agreement": "keyAgreement"}
MAX_DOC = 2**20


def derive_did(entropy):
    require(isinstance(entropy, bytes) and len(entropy) == 32, "invalidDid", "expected 32 entropy bytes")
    return "did:seshat:" + sha3(entropy)


def signing_input(document):
    return canonical({key: value for key, value in document.items() if key != "proof"})


def validate_services(doc):
    """Check the optional `service` entries and return their ids.

    DID Core shape: `id` is this DID plus a fragment that is unique in the document and does not
    collide with a key id, `type` is a non-empty string or list of them, `serviceEndpoint` is a
    non-empty string, an object or a non-empty list of strings. The entries are covered by the
    document proof like every other member, so nothing here needs to be signed twice.
    """
    entries = doc.get("service", MISSING)
    if entries is MISSING:
        return []
    require(isinstance(entries, list), "invalidDocument", "service must be an array")
    taken = {method.get("id") for method in doc.get("verificationMethod", []) if isinstance(method, dict)}
    ids = []
    for entry in entries:
        require(isinstance(entry, dict), "invalidDocument", "a service entry is an object")
        ref = entry.get("id")
        require(isinstance(ref, str) and ref.startswith(doc["id"] + "#") and len(ref) > len(doc["id"]) + 1 and
                ref not in taken, "invalidDocument",
                "a service id must be this DID with a fragment unique in the document")
        taken.add(ref)
        ids.append(ref)
        kind = entry.get("type")
        require((isinstance(kind, str) and kind) or
                (isinstance(kind, list) and kind and all(isinstance(t, str) and t for t in kind)),
                "invalidDocument", "a service type is a non-empty string or list of them")
        endpoint = entry.get("serviceEndpoint")
        require((isinstance(endpoint, str) and endpoint) or isinstance(endpoint, dict) or
                (isinstance(endpoint, list) and endpoint and
                 all(isinstance(uri, str) and uri for uri in endpoint)),
                "invalidDocument", "a service endpoint is a string, an object or a list of strings")
    return ids


def _record(role, private, number, now):
    raw = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return dict(key_id=f"{KEY_IDS[role]}-{number}", role=role, type=KEY_TYPES[role],
                public_key_multibase=multibase(raw, role), active_from=stamp(now), active_until=None, revoked_at=None)


def _brief(row):
    return {k: row[k] for k in ("type", "public_key_multibase")}


def _private(role):
    return X25519PrivateKey.generate() if role == "agreement" else Ed25519PrivateKey.generate()


@dataclass
class Identity:
    # Do not print or serialize identity secrets from this prototype.
    __repr__ = object.__repr__
    did: str
    entropy: bytes
    profile: dict
    keys: dict
    home: object = MISSING

    def issue_card(self, now, exp):
        kid = self.did + "#" + next(row["key_id"] for row in self.profile["key_archive"] if row["role"] == "verification" and row["active_until"] is None and row["revoked_at"] is None)
        return issue_layer(C1, copy.deepcopy(self.profile), issuer=self.did, subject=self.did, key=self.keys["verification"],
                           kid=kid, iat=now, exp=exp, role="agent", home_registry=self.home)

    def document(self, card, *, now, deactivated=False):
        return document_from_card(card, self.did, self.keys["assertion"], now=now, deactivated=deactivated)

    def rotate(self, role, *, now):
        """Return successor and an old-assertion-key authorization; does not publish."""
        require(role in REL, "rotation")
        profile, keys = copy.deepcopy(self.profile), dict(self.keys)
        old = next(row for row in profile["key_archive"] if row["role"] == role and row["active_until"] is None)
        require(instant(old["active_from"]) < now, "rotation", "rotation must follow activation")
        previous_assertion = next(row["key_id"] for row in profile["key_archive"] if row["role"] == "assertion" and row["active_until"] is None and row["revoked_at"] is None)
        old["active_until"] = stamp(now)
        keys[role] = _private(role)
        number = 1 + max(int(r["key_id"].rsplit("-", 1)[1]) for r in profile["key_archive"] if r["role"] == role)
        new = _record(role, keys[role], number, now)
        profile["key_archive"].append(new)
        profile["cryptographic_keys"][KEY_NAMES[role]] = _brief(new)
        # Field names and exact rotation serialization are not specified.
        change = dict(key_id=old["key_id"], role=role, rotated_at=stamp(now), previous_key_multibase=old["public_key_multibase"],
                      new_key_multibase=new["public_key_multibase"], signed_by=previous_assertion, reason="key rotation")
        proof = sign(change, self.keys["assertion"], self.did + "#" + previous_assertion)
        profile["key_rotation_history"].append(change)
        profile["last_key_rotation"] = stamp(now)
        return Identity(self.did, self.entropy, profile, keys, self.home), proof


def create_identity(name, version, *, now, creator=None, home=MISSING):
    entropy = os.urandom(32)
    did = derive_did(entropy)
    if creator is None:
        creator = did  # Local convenience; verifiers can demand independent creator proof.
    require(is_did_ref(creator) and (home is MISSING or home is None or is_did(home)), "schema")
    keys = {role: _private(role) for role in REL}
    rows = [_record(role, keys[role], 1, now) for role in REL]
    profile = dict(did=did, agent_name=name, agent_version=version, creator_did=creator, created_at=stamp(now), did_document_url=None,
                   cryptographic_keys={KEY_NAMES[r["role"]]: _brief(r) for r in rows}, key_archive=rows,
                   key_rotation_history=[], last_key_rotation=None)
    return Identity(did, entropy, profile, keys, home)


def document_from_card(card, did, assertion_private, *, now, deactivated=False):
    body = verify_card_signature(card, did, check_key_time=True)
    layer, methods, relationships, retired = body["layer"], [], {}, []
    for row in layer["key_archive"]:
        role = row["role"]
        ref = f"{did}#{row['key_id']}"
        methods.append(dict(id=ref, controller=did, type=KEY_TYPES[role], publicKeyMultibase=row["public_key_multibase"]))
        if row["active_until"] is None and row["revoked_at"] is None:
            require(REL[role] not in relationships, "invalidDocument", "ambiguous active key")
            relationships[REL[role]] = [ref]
        else:
            retired.append(row["key_id"])
    ext = {k: layer[k] for k in ("creator_did", "agent_name", "agent_version")}
    ext["key_archive"] = [row["key_id"] for row in layer["key_archive"]]
    if retired:
        ext["retired_keys"] = retired
    if body["seshat"].get("home_registry") is not None:
        ext["home_registry"] = body["seshat"]["home_registry"]
    if deactivated:
        ext["deactivated"] = True
    doc = {"@context": CONTEXT[:], "id": did, "controller": [did], "verificationMethod": methods,
           "seshat": ext, **relationships}
    kid = doc["assertionMethod"][0]
    doc["proof"] = dict(type="JsonWebSignature2020", created=stamp(now), proofPurpose="assertionMethod",
                        verificationMethod=kid, jws=sign(signing_input(doc), assertion_private, kid, typ="did-document"))
    verify_document(doc, requested=did)
    return doc


def verify_document(doc, *, requested=None, expected_home=None):
    require(isinstance(doc, dict) and is_did(doc.get("id")) and
            (requested is None or requested == doc["id"]), "invalidDocument", "wrong DID")
    did, methods, proof = doc["id"], doc.get("verificationMethod"), doc.get("proof")
    require(isinstance(methods, list) and isinstance(proof, dict), "invalidDocument", "missing methods or proof")
    keys = {}
    for method in methods:
        require(isinstance(method, dict), "invalidDocument")
        ref = method.get("id")
        require(isinstance(ref, str) and ref.startswith(did + "#") and ref not in keys and
                method.get("controller") == did, "invalidDocument", "invalid method id/controller")
        bare = ref.split("#", 1)[1]
        role = next((r for r in REL if _id_for(r, bare)), None)
        require(role is not None and method.get("type") == KEY_TYPES[role], "invalidDocument", "key type/role mismatch")
        keys[ref] = role, decode_multibase(method.get("publicKeyMultibase"), role)
    validate_services(doc)
    ext = doc.get("seshat", {})
    require(isinstance(ext, dict), "invalidDocument")
    home = ext.get("home_registry", MISSING)
    require(home is MISSING or is_did(home), "invalidDocument", "invalid home registry")
    require(expected_home is None or home == expected_home, "invalidDocument", "unexpected home registry")
    require("deactivated" not in ext or type(ext["deactivated"]) is bool, "invalidDocument")
    retired = ext.get("retired_keys", [])
    require(isinstance(retired, list) and all(isinstance(x, str) for x in retired), "invalidDocument")
    for role, field in REL.items():
        if role == "agreement" and field not in doc:
            continue
        refs = doc.get(field)
        require(isinstance(refs, list) and len(refs) == 1 and isinstance(refs[0], str) and
                refs[0] in keys and keys[refs[0]][0] == role and refs[0] not in retired and refs[0].split("#",1)[1] not in retired,
                "invalidDocument", f"invalid {field} relationship")
    kid = proof.get("verificationMethod")
    require(proof.get("type") == "JsonWebSignature2020" and proof.get("proofPurpose") == "assertionMethod" and
            kid == doc["assertionMethod"][0], "invalidDocument", "proof is not by the current assertion key")
    instant(proof.get("created"))
    key = Ed25519PublicKey.from_public_bytes(keys[kid][1])
    verify(proof.get("jws"), key, expected=signing_input(doc), kid=kid, check="invalidDocument")
    return doc


class FileSource:
    def __init__(self, directory):
        self.directory = Path(directory)

    def __call__(self, did):
        require(is_did(did), "invalidDid")
        with (self.directory / (did.split(":")[-1] + ".json")).open("rb") as handle:
            return _read(handle)

    def publish(self, document):
        verify_document(document)
        path = self.directory / (document["id"].split(":")[-1] + ".json")
        if path.exists():
            prior = self(document["id"])
            verify_document(prior)
            require(not prior.get("seshat", {}).get("deactivated"), "invalidDocument", "deactivation is terminal")
        path.write_bytes(canonical(document) + b"\n")
        return path


def _read(handle):
    data = handle.read(MAX_DOC + 1)
    require(len(data) <= MAX_DOC, "invalidDocument", "document exceeds configured size limit")
    return json_loads(data)


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


class HttpsSource:
    """Profiles B and C for an operator-configured HTTPS source, without redirects."""
    def __init__(self, base, *, timeout=5, expected_home=None):
        parts = urlsplit(base)
        require(parts.scheme == "https" and parts.hostname and not (parts.username or parts.password or parts.query or parts.fragment), "sourceUnavailable")
        self.base, self.timeout, self.expected_home = base.rstrip("/"), timeout, expected_home
        self.opener = build_opener(_NoRedirect())

    def __call__(self, did):
        require(is_did(did), "invalidDid")
        url = self.base + "/did/seshat/" + did.split(":")[-1]
        req = Request(url, headers={"Accept": "application/did+json, application/did-resolution+json"})
        try:
            with self.opener.open(req, timeout=self.timeout) as handle:
                require(handle.headers.get_content_type() in ("application/did+json", "application/did-resolution+json"),
                        "invalidDocument", "wrong media type")
                return _read(handle)
        except HTTPError as exc:
            if exc.code == 404:
                return None
            raise OSError(f"DID source returned HTTP {exc.code}") from exc


class Resolver:
    def __init__(self, sources):
        self.sources = tuple(sources)
        self.latest = {}
        self.deactivated = set()

    def resolve(self, did):
        def fail(code):
            return dict(didResolutionMetadata={"error": code}, didDocument=None, didDocumentMetadata={})
        if not is_did(did):
            return fail("methodNotSupported" if is_did_ref(did) and not did.startswith("did:seshat:") else "invalidDid")
        unavailable = False
        for source in self.sources:
            try:
                reply = source(did)
            except FileNotFoundError:
                continue
            except (TimeoutError, OSError):
                unavailable = True
                continue
            except (ValueError, TypeError):
                return fail("invalidDocument")
            if reply is None:
                continue
            try:
                if isinstance(reply, dict) and "didDocument" in reply:
                    doc = reply["didDocument"]
                    metadata = reply.get("didDocumentMetadata", {})
                    require(isinstance(metadata, dict) and not reply.get("didResolutionMetadata", {}).get("error"), "invalidDocument")
                else:
                    doc, metadata = reply, {}
                verify_document(doc, requested=did, expected_home=getattr(source, "expected_home", None))
                created = instant(doc["proof"]["created"])
                require(created >= self.latest.get(did, float("-inf")), "invalidDocument", "document went backward")
                self.latest[did] = created
                if metadata.get("deactivated") is True or doc.get("seshat", {}).get("deactivated") is True:
                    self.deactivated.add(did)
                return dict(didResolutionMetadata={"contentType": "application/did+json"}, didDocument=doc,
                            didDocumentMetadata={"created": doc["proof"]["created"],
                                                 **({"deactivated": True} if did in self.deactivated else {})})
            except (ValueError, TypeError, AttributeError, KeyError):
                return fail("invalidDocument")
        return fail("sourceUnavailable" if unavailable or not self.sources else "notFound")
