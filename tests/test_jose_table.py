# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""The JWS algorithm table (jose.ALGORITHMS): which provider runs each algorithm, which rows still
wait for a library release, and both providers verifying and signing in parallel."""

import base64
import json
import sys
import threading
from pathlib import Path

import pytest
from joserfc.jws import JWSRegistry

from gnap_caep_risc import GnapError, jose, load_client_key, verify_compact_jws
from gnap_caep_risc.jwsd import detached_jws
from gnap_caep_risc.keys import SIGNING_ALGS
from gnap_caep_risc.sigalgs import jws_key
from gnap_caep_risc.signer import PQ_ALGS, generate_signer, private_pem
from gnap_caep_risc.ssf.jws import SUPPORTED_JWS_ALGS

VECTORS = Path(__file__).parent / "fixtures" / "sig-interop"
INDEX = json.loads((VECTORS / "index.json").read_text())["vectors"]

# Every row still on this library's own code, and the release that lets it move to joserfc.
# When joserfc releases one of them, test_an_iya_row_is_not_in_the_installed_joserfc fails:
# flip the row in jose.ALGORITHMS to "standard" and move it out of this list.
IYA_ROWS = {
    "ML-DSA-44": "joserfc with RFC 9964 AKP keys and ML-DSA",
    "ML-DSA-65": "joserfc with RFC 9964 AKP keys and ML-DSA",
    "ML-DSA-87": "joserfc with RFC 9964 AKP keys and ML-DSA",
    "SLH-DSA-SHA2-128s": "joserfc with AKP keys and SLH-DSA, and cryptography with SLH-DSA",
    "SLH-DSA-SHAKE-128s": "joserfc with AKP keys and SLH-DSA, and cryptography with SLH-DSA",
    "ML-DSA-44-ES256": "joserfc with the composites, once the JOSE draft is an RFC",
    "ML-DSA-65-ES256": "joserfc with the composites, once the JOSE draft is an RFC",
    "ML-DSA-65-ES384": "joserfc with the composites, once the JOSE draft is an RFC",
    "ML-DSA-87-ES384": "joserfc with the composites, once the JOSE draft is an RFC",
    "ML-DSA-44-Ed25519": "joserfc with the composites, once the JOSE draft is an RFC",
    "ML-DSA-65-Ed25519": "none expected: a draft -03 name",
    "ML-DSA-87-Ed448": "none expected: a draft -03 name",
}


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _load(name):
    return json.loads((VECTORS / name).read_text())


def test_every_verified_and_signed_algorithm_has_one_row():
    assert set(SUPPORTED_JWS_ALGS) == set(jose.ALGORITHMS)
    assert set(SIGNING_ALGS) <= set(jose.ALGORITHMS)
    assert {alg for alg, row in jose.ALGORITHMS.items() if row.provider not in (jose.STANDARD, jose.IYA)} == set()


def test_the_iya_rows_are_listed_with_the_release_they_wait_for():
    rows = jose.iya_rows()
    assert set(rows) == set(IYA_ROWS)
    for alg, expected in rows.items():
        assert expected, f"{alg} names no release to wait for"
    assert set(rows) == set(PQ_ALGS)


@pytest.mark.parametrize("alg", sorted(IYA_ROWS))
def test_an_iya_row_is_not_in_the_installed_joserfc(alg):
    # joserfc's own registry, which this library never writes to (jose._Registry has its own copy).
    assert alg not in JWSRegistry.algorithms, f"joserfc now has {alg}: move its row to standard"


@pytest.mark.parametrize("alg", sorted(a for a, r in jose.ALGORITHMS.items() if r.provider == jose.STANDARD))
def test_a_standard_row_is_joserfcs_own_model(alg):
    assert alg in JWSRegistry.algorithms
    assert jose.model(alg) is JWSRegistry.algorithms[alg]


def test_a_registry_allows_only_the_algorithm_asked_for():
    vector = _load("jws/ES256.json")
    obj = jose.extract(vector["token"], "ES256")
    assert obj.headers()["alg"] == "ES256"
    with pytest.raises(Exception, match="not allowed"):
        jose.registry("RS256").get_alg("ES256")
    for refused in ("none", "HS256"):
        with pytest.raises(Exception):
            jose.registry("ES256").get_alg(refused)


def test_b64_false_is_refused():
    vector = _load("jws/ES256.json")
    _head, payload, sig = vector["token"].split(".")
    header = _b64(json.dumps({"alg": "ES256", "kid": vector["jwks"]["keys"][0].get("kid"), "b64": False}).encode())
    with pytest.raises(GnapError) as caught:
        verify_compact_jws(f"{header}.{payload}.{sig}", vector["jwks"]["keys"])
    assert caught.value.code == "signature"


def _mixed_vectors():
    wanted = ("ES256", "ES256K", "RS256", "PS384", "EdDSA", "ML-DSA-44", "ML-DSA-65-ES256",
              "ML-DSA-44-Ed25519", "SLH-DSA-SHA2-128s")
    return [_load(e["file"]) for e in INDEX
            if e["kind"] == "jws" and e["alg"] in wanted and e["expect"] in ("valid", "invalid")]


def test_standard_and_iya_rows_verify_and_sign_in_parallel():
    vectors = _mixed_vectors()
    assert {v["alg"] for v in vectors} >= {"ES256", "ML-DSA-44", "SLH-DSA-SHA2-128s"}
    keys = {alg: load_client_key(private_pem(generate_signer(alg)), None, "jwsd", alg)
            for alg in ("ES256", "PS256", "EdDSA", "ML-DSA-44", "ML-DSA-65-ES256")}
    threads = 12
    barrier = threading.Barrier(threads)
    errors = []
    before = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)

    def run(index):
        barrier.wait()
        try:
            for round_ in range(3):
                for vector in vectors[index % len(vectors):] + vectors[:index % len(vectors)]:
                    if vector["expect"] == "valid":
                        assert verify_compact_jws(vector["token"], vector["jwks"]["keys"])["payload"] == vector["payload"]
                    else:
                        with pytest.raises(GnapError, match="does not verify"):
                            verify_compact_jws(vector["token"], vector["jwks"]["keys"])
                for alg, key in keys.items():
                    body = json.dumps({"i": index, "r": round_})
                    head, payload, sig = detached_jws(key, "POST", "https://as.example.test/gnap", body).split(".")
                    verifier = jws_key(key.jwk, alg)
                    assert verifier.verify(f"{head}.{payload}".encode(), base64.urlsafe_b64decode(sig + "=" * (-len(sig) % 4)))
        except Exception as error:  # noqa: BLE001 - every failure is collected
            errors.append(error)

    workers = [threading.Thread(target=run, args=(i,)) for i in range(threads)]
    try:
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(timeout=300)
    finally:
        sys.setswitchinterval(before)
    assert not any(worker.is_alive() for worker in workers)
    assert not errors, errors[:3]
