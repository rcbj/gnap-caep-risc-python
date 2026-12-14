# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""Every algorithm the client instance key signs a GNAP key proof with, verified by the library's own verifier.

Each case signs an httpsig (RFC 9421) grant request and a jwsd (RFC 9635 7.3.3) detached JWS, then
checks both with sigalgs.jws_key over the signature base and the JWS signing input it rebuilds.

With OUTBOUND_ARTIFACTS=<dir> each signed request is also written there in the input format of
sig-interop-vectors/outbound/tools/sts-verify.mjs, so iya-sts's own GNAP verifier can be run over
them. iya-sts refuses post-quantum GNAP key proofs until rcbj/iya-sts#2709: those files say
"accepted" (what iya-sts should do) and carry known_defect naming the issue.
"""

import base64
import json
import os
import re
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, rsa, x448, x25519

from gnap_caep_risc import GnapError, load_client_key, public_key_object
from gnap_caep_risc.config import resolve_config
from gnap_caep_risc.httpsig import sign_request
from gnap_caep_risc.jwsd import detached_jws
from gnap_caep_risc.keys import SIGNING_ALGS
from gnap_caep_risc.sigalgs import jws_key
from gnap_caep_risc.signer import PQ_ALGS, generate_signer, load_signer, private_pem

TARGET = "https://as.example.test/gnap"
CREATED = 1797033600
PENDING_2709 = (
    "iya-sts refuses post-quantum GNAP key proofs (httpsig, jwsd, jws) until rcbj/iya-sts#2709; "
    "this library signs them per RFC 9421 / RFC 9635 and they verify with its own verifier"
)

# (case id, alg, how to make the key)
CASES = [(alg, alg, lambda alg=alg: generate_signer(alg)) for alg in SIGNING_ALGS] + [
    ("EdDSA-Ed448", "EdDSA", lambda: load_signer(ed448.Ed448PrivateKey.generate())),
]


def _pem(source):
    return private_pem(source)


def _b64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _write(name: str, artifact: dict):
    out = os.environ.get("OUTBOUND_ARTIFACTS")
    if not out:
        return
    Path(out).mkdir(parents=True, exist_ok=True)
    (Path(out) / f"{name}.json").write_text(json.dumps(artifact, indent=1))


def _artifact(case, proof, alg, key, headers, body):
    artifact = {
        "kind": "gnap", "alg": alg, "proof": proof, "now": CREATED,
        "description": f"gnap-caep-risc-python {proof} grant request signed with {case}",
        "method": "POST", "target_uri": TARGET, "headers": headers, "body": body,
        "client_key": public_key_object(key), "expect": "accepted",
    }
    if alg in PQ_ALGS:
        artifact["known_defect"] = PENDING_2709
    if alg == "ES256K":  # product accepts ES256K only where the realm lists it (keys.signingAlgorithms)
        del artifact["expect"]
        artifact["expect_by_mode"] = {"development": "accepted", "product": "refused"}
    return artifact


@pytest.mark.parametrize("case,alg,make", CASES, ids=[case for case, _a, _m in CASES])
def test_signs_httpsig_and_jwsd_and_the_signature_verifies(case, alg, make):
    signer = make()
    for proof in ("httpsig", "jwsd"):
        key = load_client_key(_pem(signer), None, proof, alg)
        assert key.alg == alg
        jwk = public_key_object(key)["jwk"]
        assert jwk["alg"] == alg and jwk["kid"] == key.kid
        verifier = jws_key(jwk, alg)
        body = json.dumps({"access_token": {"access": ["read"]}, "client": {"key": public_key_object(key)}},
                          separators=(",", ":"))
        if proof == "httpsig":
            added = sign_request(key, "POST", TARGET, {"content-type": "application/json"}, body, created=CREATED)
            params = re.fullmatch(r"sig1=(.*)", added["signature-input"]).group(1)
            assert "alg=" not in params and 'tag="gnap"' in params and f'keyid="{key.kid}"' in params
            base = (f'"@method": POST\n"@target-uri": {TARGET}\n"content-digest": {added["content-digest"]}\n'
                    f'"@signature-params": {params}')
            signature = base64.b64decode(re.fullmatch(r"sig1=:(.*):", added["signature"]).group(1))
            assert verifier.verify(base.encode(), signature), case
            assert not verifier.verify(base.encode() + b"x", signature)
            headers = {"content-type": "application/json", **added}
        else:
            token = detached_jws(key, "POST", TARGET, body, created=CREATED)
            head, payload, sig = token.split(".")
            header = json.loads(_b64(head))
            assert header["alg"] == alg and header["typ"] == "gnap-binding-jwsd" and header["kid"] == key.kid
            assert payload  # the payload is the body's hash, detached in the header as sent
            assert verifier.verify(f"{head}.{payload}".encode(), _b64(sig)), case
            headers = {"content-type": "application/json", "detached-jws": f"{head}..{sig}"}
        _write(f"gnap--{proof}--{case}", _artifact(case, proof, alg, key, headers, body))


def test_every_offered_algorithm_has_a_signing_case():
    assert {alg for _case, alg, _make in CASES} == set(SIGNING_ALGS)
    assert "EdDSA-Ed448" in {case for case, _a, _m in CASES}


def test_a_private_jwk_loads_and_signs_like_its_pem():
    for alg in ("ML-DSA-65", "SLH-DSA-SHA2-128s", "ML-DSA-87-ES384", "ML-DSA-87-Ed448", "ES256K", "PS512"):
        signer = generate_signer(alg)
        from_jwk = load_client_key(json.dumps(signer.private_jwk()), None, "httpsig", alg)
        from_pem = load_client_key(_pem(signer), None, "httpsig", alg)
        assert from_jwk.jwk == from_pem.jwk
        assert jws_key(from_jwk.jwk, alg).verify(b"m", from_jwk.signer.sign(b"m"))


def test_the_akp_thumbprint_uses_alg_kty_and_pub():
    signer = generate_signer("ML-DSA-44")
    key = load_client_key(_pem(signer), None, "httpsig")
    canonical = json.dumps({"alg": "ML-DSA-44", "kty": "AKP", "pub": signer.public_jwk["pub"]}, separators=(",", ":"))
    import hashlib
    assert key.kid == base64.urlsafe_b64encode(hashlib.sha256(canonical.encode()).digest()).rstrip(b"=").decode()


def test_the_ecdsa_composites_present_the_07_form():
    for alg, point in (("ML-DSA-44-ES256", 65), ("ML-DSA-87-ES384", 97)):
        key = load_client_key(_pem(generate_signer(alg)), None, "httpsig")
        ml = {"ML-DSA-44-ES256": 1312, "ML-DSA-87-ES384": 2592}[alg]
        pub = _b64(key.jwk["pub"])
        assert len(pub) == ml + point and pub[ml] == 4


# --- #60 and the key checks ---------------------------------------------------------------

def _pkcs8(key) -> str:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption()).decode()


def test_a_secp256k1_key_is_es256k_with_its_own_curve_name():
    key = load_client_key(_pkcs8(ec.generate_private_key(ec.SECP256K1())), None, "httpsig")
    assert key.alg == "ES256K" and key.jwk["crv"] == "secp256k1"


@pytest.mark.parametrize("curve", [ec.SECP224R1(), ec.BrainpoolP256R1(), ec.SECP256K1()], ids=lambda c: c.name)
def test_the_curve_is_named_by_its_oid_never_its_size(curve):
    pem = _pkcs8(ec.generate_private_key(curve))
    if curve.name == "secp256k1":
        assert load_client_key(pem, None, "httpsig").jwk["crv"] == "secp256k1"
        return
    with pytest.raises(GnapError, match="has no JWS algorithm") as caught:
        load_client_key(pem, None, "httpsig")
    assert caught.value.code == "config"


def test_an_rsa_key_under_2048_bits_is_refused():
    with pytest.raises(GnapError, match="1024 bits") as caught:
        load_client_key(_pkcs8(rsa.generate_private_key(65537, 1024)), None, "httpsig")
    assert caught.value.code == "config"


@pytest.mark.parametrize("make", [x25519.X25519PrivateKey.generate, x448.X448PrivateKey.generate], ids=["X25519", "X448"])
def test_a_key_agreement_key_is_refused_as_a_signing_key(make):
    with pytest.raises(GnapError, match="key-agreement") as caught:
        load_client_key(_pkcs8(make()), None, "httpsig")
    assert caught.value.code == "config"


def test_the_rsa_pss_and_sha384_sha512_paths_are_reachable_with_key_alg(tmp_path):
    pem = _pkcs8(rsa.generate_private_key(65537, 2048))
    (tmp_path / "client.key").write_text(pem)
    for alg in ("RS256", "RS384", "RS512", "PS256", "PS384", "PS512"):
        config = resolve_config({
            "application": "app", "grantEndpoint": "https://as.example.test/gnap", "keyProof": "httpsig",
            "privateKey": "file:client.key", "keyAlg": alg, "signals": False, "access": ["read"],
        }, tmp_path)
        assert config.key.alg == alg and config.key.jwk["alg"] == alg
        assert jws_key(config.key.jwk, alg).verify(b"m", config.key.signer.sign(b"m"))
    assert load_client_key(pem, None, "httpsig").alg == "RS256"  # the default stays RS256


def test_key_alg_must_fit_the_key(tmp_path):
    (tmp_path / "client.key").write_text(_pkcs8(ec.generate_private_key(ec.SECP256R1())))
    base = {"application": "app", "grantEndpoint": "https://as.example.test/gnap", "privateKey": "file:client.key",
            "signals": False, "access": ["read"]}
    with pytest.raises(GnapError, match="cannot sign ES384"):
        resolve_config(dict(base, keyAlg="ES384"), tmp_path)
    with pytest.raises(GnapError, match="keyAlg must be one of"):
        resolve_config(dict(base, keyAlg="HS256"), tmp_path)
    assert resolve_config(dict(base, keyAlg="ES256"), tmp_path).key.alg == "ES256"


def test_an_inline_private_jwk_object_is_accepted(tmp_path):
    signer = generate_signer("ML-DSA-65")
    config = resolve_config({
        "application": "app", "grantEndpoint": "https://as.example.test/gnap", "keyProof": "jwsd",
        "privateKey": signer.private_jwk(), "signals": False, "access": ["read"],
    }, tmp_path)
    assert config.key.alg == "ML-DSA-65" and config.key.jwk["kty"] == "AKP"
