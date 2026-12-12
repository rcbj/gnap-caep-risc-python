# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""Every JWS algorithm iya-sts signs, through the Security Event Token verifier, from the interop vectors."""

import base64
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519

from gnap_caep_risc import verify_compact_jws
from gnap_caep_risc.errors import GnapError
from gnap_caep_risc.sigalgs import composite_message
from gnap_caep_risc.ssf.jws import SUPPORTED_JWS_ALGS

VECTORS = Path(__file__).parent / "fixtures" / "sig-interop"
INDEX = json.loads((VECTORS / "index.json").read_text())["vectors"]
JWS = [entry for entry in INDEX if entry["kind"] == "jws"]
# HMAC is never accepted on a Security Event Token.
ASYMMETRIC = [entry for entry in JWS if not entry["alg"].startswith("HS")]


def _load(entry):
    return json.loads((VECTORS / entry["file"]).read_text())


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


@pytest.mark.parametrize("entry", [e for e in ASYMMETRIC if e["expect"] == "valid"], ids=lambda e: e["file"])
def test_a_valid_vector_verifies(entry):
    vector = _load(entry)
    verified = verify_compact_jws(vector["token"], vector["jwks"]["keys"])
    assert verified["header"]["alg"] == vector["alg"]
    assert verified["payload"] == vector["payload"]


@pytest.mark.parametrize("entry", [e for e in ASYMMETRIC if e["expect"] == "invalid"], ids=lambda e: e["file"])
def test_an_invalid_vector_is_refused(entry):
    vector = _load(entry)
    with pytest.raises(GnapError, match="does not verify") as caught:
        verify_compact_jws(vector["token"], vector["jwks"]["keys"])
    assert caught.value.code == "signature"


@pytest.mark.parametrize("entry", [e for e in JWS if e["alg"].startswith("HS")], ids=lambda e: e["file"])
def test_an_hmac_set_is_refused(entry):
    vector = _load(entry)
    with pytest.raises(GnapError, match="does not verify"):
        verify_compact_jws(vector["token"], vector["jwks"]["keys"])


@pytest.mark.parametrize(
    "entry", [e for e in JWS if e["expect"] == "valid" and "composite" in _load(e)], ids=lambda e: e["file"]
)
def test_the_composite_message_representative_matches(entry):
    vector = _load(entry)
    head, body, _sig = vector["token"].split(".")
    built = composite_message(vector["alg"], f"{head}.{body}".encode("ascii"))
    assert built.hex() == vector["composite"]["message_representative_hex"].lower()


def _ed25519_token():
    """iya-sts never puts the RFC 9864 name Ed25519 on a JWS, so this case is signed here."""
    key = ed25519.Ed25519PrivateKey.generate()
    raw = key.public_key().public_bytes_raw()
    header = _b64(json.dumps({"typ": "secevent+jwt", "alg": "Ed25519", "kid": "local-ed25519"}).encode())
    payload = _b64(json.dumps({"jti": "local"}).encode())
    signature = _b64(key.sign(f"{header}.{payload}".encode("ascii")))
    jwk = {"kty": "OKP", "crv": "Ed25519", "x": _b64(raw), "kid": "local-ed25519", "use": "sig"}
    return f"{header}.{payload}.{signature}", [jwk]


def test_ed25519_names_only_an_ed25519_key():
    token, keys = _ed25519_token()
    assert verify_compact_jws(token, keys)["payload"] == {"jti": "local"}
    ed448 = _load({"file": "jws/EdDSA-ed448.json"})
    swapped = [dict(ed448["jwks"]["keys"][0], kid="local-ed25519")]
    with pytest.raises(GnapError, match="no OKP signing key"):
        verify_compact_jws(token, swapped)


def test_eddsa_takes_the_curve_from_the_key():
    for name in ("jws/EdDSA-ed25519.json", "jws/EdDSA-ed448.json"):
        vector = _load({"file": name})
        both = _load({"file": "jws/EdDSA-ed25519.json"})["jwks"]["keys"] + _load({"file": "jws/EdDSA-ed448.json"})["jwks"]["keys"]
        assert verify_compact_jws(vector["token"], both)["payload"] == vector["payload"]
    ed448 = _load({"file": "jws/EdDSA-ed448.json"})
    lying = [dict(ed448["jwks"]["keys"][0], crv="Ed25519")]
    with pytest.raises(GnapError, match="cannot be read"):
        verify_compact_jws(ed448["token"], lying)


def test_an_akp_key_for_another_algorithm_is_not_used():
    vector = _load({"file": "jws/ML-DSA-65.json"})
    other = [dict(vector["jwks"]["keys"][0], alg="ML-DSA-44")]
    with pytest.raises(GnapError, match="no AKP signing key"):
        verify_compact_jws(vector["token"], other)


def test_every_listed_algorithm_has_a_passing_case():
    passing = set()
    for entry in ASYMMETRIC:
        if entry["expect"] != "valid":
            continue
        vector = _load(entry)
        verify_compact_jws(vector["token"], vector["jwks"]["keys"])
        passing.add(vector["alg"])
    token, keys = _ed25519_token()
    verify_compact_jws(token, keys)
    passing.add("Ed25519")
    missing = [alg for alg in SUPPORTED_JWS_ALGS if alg not in passing]
    assert not missing, f"listed but never verified: {missing}"
