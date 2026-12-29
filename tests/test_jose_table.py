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


def _fresh_es256(header: dict, payload: bytes = b'{"jti":"fresh"}'):
    """A token signed here over exactly this header, so only the header can make it fail."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

    key = ec.generate_private_key(ec.SECP256R1())
    numbers = key.public_key().public_numbers()
    jwk = {"kty": "EC", "crv": "P-256", "kid": "fresh", "use": "sig",
           "x": _b64(numbers.x.to_bytes(32, "big")), "y": _b64(numbers.y.to_bytes(32, "big"))}
    signing_input = _b64(json.dumps(header).encode()) + "." + _b64(payload)
    r, s = decode_dss_signature(key.sign(signing_input.encode("ascii"), ec.ECDSA(hashes.SHA256())))
    return f"{signing_input}.{_b64(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}", [jwk]


def test_a_fresh_token_verifies():
    token, keys = _fresh_es256({"alg": "ES256", "kid": "fresh"})
    assert verify_compact_jws(token, keys)["payload"] == {"jti": "fresh"}


def test_b64_false_without_crit_is_refused():
    token, keys = _fresh_es256({"alg": "ES256", "kid": "fresh", "b64": False})
    with pytest.raises(GnapError, match="^the token's header is not one this client accepts$") as caught:
        verify_compact_jws(token, keys)
    assert caught.value.code == "signature"


def test_b64_false_with_crit_is_refused_as_crit():
    token, keys = _fresh_es256({"alg": "ES256", "kid": "fresh", "b64": False, "crit": ["b64"]})
    with pytest.raises(GnapError, match="crit member this client does not understand") as caught:
        verify_compact_jws(token, keys)
    assert caught.value.code == "signature"


def test_a_non_string_kid_is_refused():
    token, keys = _fresh_es256({"alg": "ES256", "kid": 7})
    with pytest.raises(GnapError, match="^the token's header is not one this client accepts$"):
        verify_compact_jws(token, keys)


def test_the_size_limits_admit_large_headers_and_sets():
    # An x5c chain of three ML-DSA-87 certificates is about 3 x 7.5 KB of DER.
    chain = [_b64(b"\x30" * 7600) for _ in range(3)]
    big = json.dumps({"jti": "big", "events": {"x": "y" * 400_000}}).encode()
    token, keys = _fresh_es256({"alg": "ES256", "kid": "fresh", "x5c": chain}, big)
    assert verify_compact_jws(token, keys)["payload"]["jti"] == "big"


@pytest.mark.parametrize("where", ["header", "payload"])
def test_an_oversized_token_has_its_own_message(where):
    header = {"alg": "ES256", "kid": "fresh"}
    payload = b'{"jti":"x"}'
    if where == "header":
        header["pad"] = "h" * (jose.MAX_HEADER_OCTETS + 1)
    else:
        payload = json.dumps({"pad": "p" * (jose.MAX_PAYLOAD_OCTETS + 1)}).encode()
    token, keys = _fresh_es256(header, payload)
    with pytest.raises(GnapError, match="^the token is larger than this client accepts$") as caught:
        verify_compact_jws(token, keys)
    assert caught.value.code == "signature"


def test_nothing_from_joserfc_escapes(monkeypatch):
    token, keys = _fresh_es256({"alg": "ES256", "kid": "fresh"})
    for raised in (AttributeError("inside joserfc"), TypeError("inside joserfc"), KeyError("x")):
        def boom(*_args, raised=raised, **_kwargs):
            raise raised

        monkeypatch.setattr(jose.jws, "validate_compact", boom)
        with pytest.raises(GnapError, match="does not verify") as caught:
            verify_compact_jws(token, keys)
        assert "inside joserfc" not in str(caught.value)
        monkeypatch.setattr(jose.jws, "extract_compact", boom)
        with pytest.raises(GnapError, match="^the token's header is not one this client accepts$"):
            verify_compact_jws(token, keys)
        monkeypatch.undo()


def test_a_key_joserfc_cannot_import_has_a_fixed_message(monkeypatch):
    token, keys = _fresh_es256({"alg": "ES256", "kid": "fresh"})

    def boom(*_args, **_kwargs):
        raise ValueError("joserfc's own words")

    monkeypatch.setattr(jose.ECKey, "import_key", boom)
    with pytest.raises(GnapError, match="cannot be read") as caught:
        verify_compact_jws(token, keys)
    assert "joserfc's own words" not in str(caught.value)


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


_JOSERFC_ALONE = """
import json
from joserfc.jwk import RSAKey
from joserfc.jws import JWSRegistry
{extra}
key = RSAKey.generate_key(2048)
print(json.dumps({{
    "algorithms": sorted(JWSRegistry.algorithms),
    "recommended": sorted(JWSRegistry.recommended),
    "guessed": JWSRegistry.guess_algorithm(key, JWSRegistry.Strategy.SECURITY).name,
}}))
"""


def _joserfc_state(extra: str) -> dict:
    import subprocess

    out = subprocess.run([sys.executable, "-c", _JOSERFC_ALONE.format(extra=extra)],
                         check=True, capture_output=True, text=True).stdout
    return json.loads(out)


def test_importing_the_library_leaves_joserfcs_own_table_alone():
    alone = _joserfc_state("")
    with_library = _joserfc_state("import gnap_caep_risc, gnap_caep_risc.jose")
    assert with_library == alone
    assert not set(IYA_ROWS) & set(alone["algorithms"])
    assert sorted(JWSRegistry.algorithms) == alone["algorithms"]


def test_a_plain_joserfc_decode_is_unchanged_by_the_library():
    from joserfc import jws
    from joserfc.jwk import ECKey

    key = ECKey.generate_key("P-256")
    token = jws.serialize_compact({"alg": "ES256"}, b"plain", key)
    assert jws.deserialize_compact(token, key).payload == b"plain"
    head = _b64(json.dumps({"alg": "ML-DSA-44"}).encode())
    with pytest.raises(Exception, match="not supported"):
        jws.deserialize_compact(f"{head}.{_b64(b'x')}.{_b64(b'y')}", key)


def test_an_iya_model_refuses_any_other_key_with_joserfcs_error():
    from joserfc.errors import InvalidKeyTypeError
    from joserfc.jwk import ECKey

    model = jose.model("ML-DSA-44")
    for wrong in (ECKey.generate_key("P-256"), jose.IyaKey("ML-DSA-65"), object()):
        with pytest.raises(InvalidKeyTypeError):
            model.check_key(wrong)
    with pytest.raises(InvalidKeyTypeError):
        model.sign(b"m", jose.IyaKey("ML-DSA-44"))


_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


def _flip_spare_bits(value: str) -> str:
    """The same octets with the last character's unused low bits set: a non-canonical encoding."""
    import base64 as _base64

    spare = 0b1111 if len(value) % 4 == 2 else 0b11
    altered = value[:-1] + _ALPHABET[_ALPHABET.index(value[-1]) | spare]
    assert altered != value
    assert _base64.urlsafe_b64decode(altered + "=" * (-len(altered) % 4)) == \
        _base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    return altered


def _valid_vector(alg: str):
    for entry in INDEX:
        if entry["kind"] == "jws" and entry["alg"] == alg and entry["expect"] == "valid":
            return _load(entry["file"])
    raise AssertionError(alg)


@pytest.mark.parametrize("segment", ["header", "payload", "signature"])
def test_a_non_canonical_segment_is_refused(segment):
    def make(pad):
        header = {"alg": "ES256", "kid": "fresh", "p": " " * (pad if segment == "header" else 0)}
        payload = json.dumps({"jti": "fresh", "p": " " * (pad if segment == "payload" else 0)}).encode()
        return _fresh_es256(header, payload)

    for pad in range(3):
        token, keys = make(pad)
        parts = token.split(".")
        index = ("header", "payload", "signature").index(segment)
        if len(parts[index]) % 4 in (2, 3):
            break
    else:
        raise AssertionError("no padding gave spare bits")
    assert verify_compact_jws(token, keys)
    parts[index] = _flip_spare_bits(parts[index])
    with pytest.raises(GnapError, match="not base64url") as caught:
        verify_compact_jws(".".join(parts), keys)
    assert caught.value.code == "signature"


@pytest.mark.parametrize("alg", ["ML-DSA-44", "SLH-DSA-SHA2-128s", "ML-DSA-65-ES256"])
def test_a_non_canonical_iya_signature_is_refused(alg):
    vector = _valid_vector(alg)
    parts = vector["token"].split(".")
    if len(parts[2]) % 4 not in (2, 3):
        pytest.skip(f"the {alg} signature's length leaves no spare bits")
    parts[2] = _flip_spare_bits(parts[2])
    with pytest.raises(GnapError, match="not base64url"):
        verify_compact_jws(".".join(parts), vector["jwks"]["keys"])


@pytest.mark.parametrize("alg,member", [
    # Members whose octet length is a multiple of 3 (ML-DSA-87 and RSA ones) have no spare bits.
    ("ML-DSA-44", "pub"), ("ML-DSA-65", "pub"), ("SLH-DSA-SHA2-128s", "pub"),
    ("ML-DSA-65-ES256", "pub"), ("ES256", "x"), ("ES256", "y"), ("EdDSA", "x"),
])
def test_a_non_canonical_public_jwk_member_is_refused(alg, member):
    vector = _valid_vector(alg)
    key = dict(vector["jwks"]["keys"][0])
    if len(key[member]) % 4 not in (2, 3):
        pytest.skip(f"{alg} {member}'s length leaves no spare bits")
    key[member] = _flip_spare_bits(key[member])
    with pytest.raises(GnapError, match="cannot be read"):
        verify_compact_jws(vector["token"], [key])


@pytest.mark.parametrize("alg,member", [
    ("ML-DSA-44", "priv"), ("SLH-DSA-SHA2-128s", "priv"), ("ML-DSA-65-ES256", "priv"),
    ("ES256", "d"), ("EdDSA", "d"),
])
def test_a_non_canonical_private_jwk_member_is_refused(alg, member):
    jwk = generate_signer(alg).private_jwk()
    if len(jwk[member]) % 4 not in (2, 3):
        pytest.skip(f"{alg} {member}'s length leaves no spare bits")
    jwk[member] = _flip_spare_bits(jwk[member])
    with pytest.raises(GnapError, match="not base64url"):
        load_client_key(json.dumps(jwk), None, "httpsig", alg)


def test_the_canonical_decoder():
    from gnap_caep_risc.codec import b64url_canonical

    assert b64url_canonical("") == b""
    assert b64url_canonical("AA") == b"\x00"
    for bad in ("AB", "A", "AA==", "A+", "A/", "AA AA", "\u0660\u0660", None, 7):
        assert b64url_canonical(bad) is None, bad


@pytest.mark.parametrize("value", [None, [], ["kid"], "kid"])
def test_any_crit_member_is_refused_before_joserfc(value, monkeypatch):
    token, keys = _fresh_es256({"alg": "ES256", "kid": "fresh", "crit": value})

    def never(*_args, **_kwargs):
        raise AssertionError("joserfc was asked to parse a header with crit")

    monkeypatch.setattr(jose, "extract", never)
    with pytest.raises(GnapError, match="crit member this client does not understand"):
        verify_compact_jws(token, keys)


def test_eddsa_verifies_and_signs_with_every_warning_an_error():
    import warnings

    vectors = [_load(e["file"]) for e in INDEX if e["kind"] == "jws" and e["alg"] == "EdDSA" and e["expect"] == "valid"]
    assert vectors
    with warnings.catch_warnings():  # the test's own filter; the library never touches warnings
        warnings.simplefilter("error")
        for vector in vectors:
            assert verify_compact_jws(vector["token"], vector["jwks"]["keys"])["payload"] == vector["payload"]
        key = load_client_key(private_pem(generate_signer("EdDSA")), None, "jwsd", "EdDSA")
        assert detached_jws(key, "POST", "https://as.example.test/gnap", "{}").count(".") == 2


def test_the_library_never_changes_the_warnings_filters():
    source = Path(jose.__file__).parent
    for path in source.rglob("*.py"):
        text = path.read_text()
        for name in ("catch_warnings", "filterwarnings", "simplefilter"):
            assert name not in text, f"{path} uses warnings.{name}"


@pytest.mark.parametrize("where", ["header", "payload", "signature"])
def test_an_oversized_segment_is_refused_before_it_is_decoded(where, monkeypatch):
    from gnap_caep_risc import codec
    from gnap_caep_risc.ssf import jws as ssf_jws

    token, keys = _fresh_es256({"alg": "ES256", "kid": "fresh"})
    parts = token.split(".")
    index = ("header", "payload", "signature").index(where)
    limit = {"header": jose.MAX_HEADER_OCTETS, "payload": jose.MAX_PAYLOAD_OCTETS,
             "signature": jose.MAX_SIGNATURE_OCTETS}[where]
    parts[index] = "A" * (limit + 4)  # 200 KB and more, not even valid JSON once decoded

    def never(*_args, **_kwargs):
        raise AssertionError("an oversized segment was decoded")

    monkeypatch.setattr(ssf_jws, "b64url_canonical", never)
    monkeypatch.setattr(codec, "b64url_canonical", never)
    with pytest.raises(GnapError, match="^the token is larger than this client accepts$") as caught:
        verify_compact_jws(".".join(parts), keys)
    assert caught.value.code == "signature"


def test_a_200_kb_header_gets_the_size_message():
    token, keys = _fresh_es256({"alg": "ES256", "kid": "fresh", "pad": "h" * 200_000})
    with pytest.raises(GnapError, match="^the token is larger than this client accepts$"):
        verify_compact_jws(token, keys)


def test_a_dependencys_text_never_reaches_the_key_message(monkeypatch):
    from gnap_caep_risc import sigalgs

    vector = _valid_vector("ML-DSA-44")

    class Boom:
        @staticmethod
        def from_public_bytes(_raw):
            raise ValueError("a dependency's own words")

    monkeypatch.setitem(sigalgs._MLDSA, "ML-DSA-44", (Boom, *sigalgs._MLDSA["ML-DSA-44"][1:]))
    with pytest.raises(GnapError, match="cannot be read: it cannot be imported$") as caught:
        verify_compact_jws(vector["token"], vector["jwks"]["keys"])
    assert "own words" not in str(caught.value)


def test_the_librarys_own_key_reason_is_kept():
    vector = _valid_vector("ES256")
    key = dict(vector["jwks"]["keys"][0])
    key["x"] = _b64(b"\x01" * 31)
    with pytest.raises(GnapError, match="coordinates are not 32 octets"):
        verify_compact_jws(vector["token"], [key])


def test_public_key_from_jwk_keeps_dependency_text_out():
    from gnap_caep_risc.keys import public_key_from_jwk

    with pytest.raises(GnapError) as caught:
        public_key_from_jwk({"kty": "EC", "crv": "P-256", "kid": "k", "x": "AA", "y": "AA"})
    assert str(caught.value).endswith("the key k cannot be read")
