# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT

"""Every JWS signature algorithm an iya-sts token can carry, verified.

JWS: RS/PS/ES 256/384/512 (RFC 7518), ES256K (RFC 8812), EdDSA on Ed25519 and Ed448
(RFC 8037; the key's crv decides), Ed25519 (RFC 9864), ML-DSA-44/65/87 (FIPS 204, RFC 9964),
SLH-DSA-SHA2-128s and SLH-DSA-SHAKE-128s (FIPS 205), and the composite ML-DSA algorithms of
draft-ietf-jose-pq-composite-sigs-07 and -03 (both ECDSA encodings).

ML-DSA, ECDSA, EdDSA and RSA are cryptography's; SLH-DSA is pqcrypto's, because
cryptography has no SLH-DSA. Nothing here raises on a bad signature: a miss is False.
"""

from __future__ import annotations

import base64
import hashlib
import re

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, mldsa, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
from pqcrypto.sign import slh_dsa_sha2_128s, slh_dsa_shake_128s

MIN_RSA_BITS = 2048

_SHA = {"sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512}
_B64URL = re.compile(r"[A-Za-z0-9_-]*")

# crv -> curve class, field octets
_EC = {
    "P-256": (ec.SECP256R1, 32),
    "P-384": (ec.SECP384R1, 48),
    "P-521": (ec.SECP521R1, 66),
    "secp256k1": (ec.SECP256K1, 32),
}
# alg -> crv, hash
_ECDSA = {
    "ES256": ("P-256", "sha256"),
    "ES384": ("P-384", "sha384"),
    "ES512": ("P-521", "sha512"),
    "ES256K": ("secp256k1", "sha256"),
}
# crv -> key class, public key octets, signature octets
_OKP = {
    "Ed25519": (ed25519.Ed25519PublicKey, 32, 64),
    "Ed448": (ed448.Ed448PublicKey, 57, 114),
}
# alg -> key class, public key octets, signature octets
_MLDSA = {
    "ML-DSA-44": (mldsa.MLDSA44PublicKey, 1312, 2420),
    "ML-DSA-65": (mldsa.MLDSA65PublicKey, 1952, 3309),
    "ML-DSA-87": (mldsa.MLDSA87PublicKey, 2592, 4627),
}
# alg -> pqcrypto module, public key octets, signature octets
_SLHDSA = {
    "SLH-DSA-SHA2-128s": (slh_dsa_sha2_128s, 32, 7856),
    "SLH-DSA-SHAKE-128s": (slh_dsa_shake_128s, 32, 7856),
}
# alg -> ML-DSA, traditional (crv), traditional hash, pre-hash, Label
_COMPOSITE = {
    "ML-DSA-44-ES256": ("ML-DSA-44", "P-256", "sha256", "sha256", b"COMPSIG-MLDSA44-ECDSA-P256-SHA256"),
    "ML-DSA-65-ES256": ("ML-DSA-65", "P-256", "sha256", "sha512", b"COMPSIG-MLDSA65-ECDSA-P256-SHA512"),
    "ML-DSA-65-ES384": ("ML-DSA-65", "P-384", "sha384", "sha512", b"COMPSIG-MLDSA65-ECDSA-P384-SHA512"),
    "ML-DSA-87-ES384": ("ML-DSA-87", "P-384", "sha384", "sha512", b"COMPSIG-MLDSA87-ECDSA-P384-SHA512"),
    "ML-DSA-44-Ed25519": ("ML-DSA-44", "Ed25519", None, "sha512", b"COMPSIG-MLDSA44-Ed25519-SHA512"),
    "ML-DSA-65-Ed25519": ("ML-DSA-65", "Ed25519", None, "sha512", b"COMPSIG-MLDSA65-Ed25519-SHA512"),
    "ML-DSA-87-Ed448": ("ML-DSA-87", "Ed448", None, "shake256", b"COMPSIG-MLDSA87-Ed448-SHAKE256"),
}
_COMPOSITE_PREFIX = b"CompositeAlgorithmSignatures2025"

# The asymmetric JWS algorithms verified here, and the JWK kty each needs.
JWS_ALGS = {
    "RS256": "RSA", "RS384": "RSA", "RS512": "RSA",
    "PS256": "RSA", "PS384": "RSA", "PS512": "RSA",
    "ES256": "EC", "ES384": "EC", "ES512": "EC", "ES256K": "EC",
    "EdDSA": "OKP", "Ed25519": "OKP",
    **{alg: "AKP" for alg in _MLDSA},
    **{alg: "AKP" for alg in _SLHDSA},
    **{alg: "AKP" for alg in _COMPOSITE},
}


def _b64u(value) -> bytes:
    if not isinstance(value, str) or not _B64URL.fullmatch(value):
        raise ValueError("a key member is not base64url")
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _uint(value) -> int:
    return int.from_bytes(_b64u(value), "big")


def _ecdsa_raw(key, hash_name: str, size: int, data: bytes, signature: bytes) -> bool:
    if len(signature) != 2 * size:
        return False
    r = int.from_bytes(signature[:size], "big")
    s = int.from_bytes(signature[size:], "big")
    try:
        key.verify(encode_dss_signature(r, s), data, ec.ECDSA(_SHA[hash_name]()))
        return True
    except Exception:
        return False


def _ecdsa_der(key, hash_name: str, data: bytes, signature: bytes) -> bool:
    try:
        r, s = decode_dss_signature(signature)
        if encode_dss_signature(r, s) != signature:
            return False
        key.verify(signature, data, ec.ECDSA(_SHA[hash_name]()))
        return True
    except Exception:
        return False


def _call(verify, *args) -> bool:
    try:
        verify(*args)
        return True
    except Exception:
        return False


class JwsKey:
    """A public key bound to one JWS algorithm. verify() is True or False, never an exception."""

    def __init__(self, alg: str, check):
        self.alg = alg
        self._check = check

    def verify(self, data: bytes, signature: bytes) -> bool:
        try:
            return bool(self._check(data, signature))
        except Exception:
            return False


def key_fits(jwk: dict, alg: str) -> bool:
    """True when the JWK is of the type, curve or algorithm alg needs (RFC 8725 section 3.1)."""
    kty = JWS_ALGS.get(alg)
    if kty is None or not isinstance(jwk, dict) or jwk.get("kty") != kty:
        return False
    if kty == "EC":
        return jwk.get("crv") == _ECDSA[alg][0]
    if kty == "OKP":
        return jwk.get("crv") == "Ed25519" if alg == "Ed25519" else jwk.get("crv") in _OKP
    if kty == "AKP":
        return jwk.get("alg") == alg
    return True


def jws_key(jwk: dict, alg: str) -> JwsKey:
    """The verifier for alg with this JWK. ValueError when the key cannot be read or does not fit alg."""
    if not key_fits(jwk, alg):
        raise ValueError(f"the {jwk.get('kty') if isinstance(jwk, dict) else ''} key does not fit {alg}")
    kty = JWS_ALGS[alg]
    if kty == "RSA":
        n, e = _uint(jwk.get("n")), _uint(jwk.get("e"))
        if n.bit_length() < MIN_RSA_BITS:
            raise ValueError(f"the RSA key has {n.bit_length()} bits, under {MIN_RSA_BITS}")
        if e < 3 or e % 2 == 0:
            raise ValueError("the RSA exponent is below 3 or even")
        key = rsa.RSAPublicNumbers(e, n).public_key()
        digest = _SHA["sha" + alg[2:]]
        size = (n.bit_length() + 7) // 8
        if alg.startswith("PS"):
            def check(data, signature):
                pss = padding.PSS(mgf=padding.MGF1(digest()), salt_length=digest.digest_size)
                return len(signature) == size and _call(key.verify, signature, data, pss, digest())
        else:
            def check(data, signature):
                return len(signature) == size and _call(key.verify, signature, data, padding.PKCS1v15(), digest())
        return JwsKey(alg, check)
    if kty == "EC":
        crv, hash_name = _ECDSA[alg]
        curve, size = _EC[crv]
        x, y = _b64u(jwk.get("x")), _b64u(jwk.get("y"))
        if len(x) != size or len(y) != size:
            raise ValueError(f"the {crv} key's coordinates are not {size} octets")
        key = ec.EllipticCurvePublicKey.from_encoded_point(curve(), b"\x04" + x + y)
        return JwsKey(alg, lambda data, signature: _ecdsa_raw(key, hash_name, size, data, signature))
    if kty == "OKP":
        cls, key_size, sig_size = _OKP[jwk["crv"]]
        raw = _b64u(jwk.get("x"))
        if len(raw) != key_size:
            raise ValueError(f"the {jwk['crv']} key is not {key_size} octets")
        key = cls.from_public_bytes(raw)
        return JwsKey(alg, lambda data, signature: len(signature) == sig_size and _call(key.verify, signature, data))
    pub = _b64u(jwk.get("pub"))
    if alg in _MLDSA:
        cls, key_size, sig_size = _MLDSA[alg]
        if len(pub) != key_size:
            raise ValueError(f"the {alg} key is not {key_size} octets")
        key = cls.from_public_bytes(pub)
        return JwsKey(alg, lambda data, signature: len(signature) == sig_size and _call(key.verify, signature, data))
    if alg in _SLHDSA:
        module, key_size, sig_size = _SLHDSA[alg]
        if len(pub) != key_size:
            raise ValueError(f"the {alg} key is not {key_size} octets")
        return JwsKey(alg, lambda data, signature: len(signature) == sig_size and _call(module.verify, pub, data, signature))
    return JwsKey(alg, _composite(alg, pub))


def _composite(alg: str, pub: bytes):
    ml_name, trad, trad_hash, prehash, label = _COMPOSITE[alg]
    ml_cls, ml_key_size, ml_sig_size = _MLDSA[ml_name]
    ml_key = ml_cls.from_public_bytes(pub[:ml_key_size])
    trad_pub = pub[ml_key_size:]
    if trad in _OKP:
        cls, key_size, sig_size = _OKP[trad]
        if len(trad_pub) != key_size:
            raise ValueError(f"the {alg} key is not {ml_key_size + key_size} octets")
        trad_key = cls.from_public_bytes(trad_pub)

        def check_trad(message, signature):
            return len(signature) == sig_size and _call(trad_key.verify, signature, message)
    else:
        curve, size = _EC[trad]
        if len(trad_pub) == 2 * size:  # -03: x || y
            point = b"\x04" + trad_pub
        elif len(trad_pub) == 2 * size + 1 and trad_pub[0] == 4:  # -07: 0x04 || x || y
            point = trad_pub
        else:
            raise ValueError(f"the {alg} key is the wrong length")
        trad_key = ec.EllipticCurvePublicKey.from_encoded_point(curve(), point)

        def check_trad(message, signature):
            if not 8 <= len(signature) <= 2 * size + 8:
                return False
            if _ecdsa_der(trad_key, trad_hash, message, signature):  # -07: DER
                return True
            return _ecdsa_raw(trad_key, trad_hash, size, message, signature)  # -03: r || s

    def check(data, signature):
        if len(signature) <= ml_sig_size:
            return False
        message = composite_message(alg, data)
        ml_ok = _call(ml_key.verify, signature[:ml_sig_size], message, label)
        trad_ok = check_trad(message, signature[ml_sig_size:])
        return ml_ok and trad_ok

    return check


def composite_message(alg: str, data: bytes) -> bytes:
    """M' = Prefix || Label || len(ctx)=0 || PH(M), the octets both halves of a composite sign."""
    _ml, _trad, _hash, prehash, label = _COMPOSITE[alg]
    digest = hashlib.shake_256(data).digest(64) if prehash == "shake256" else hashlib.new(prehash, data).digest()
    return _COMPOSITE_PREFIX + label + b"\x00" + digest
