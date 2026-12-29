# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT

"""The one client key. It is presented by value on the first grant and proved on every request.

A JWK's kid is its RFC 7638 thumbprint. A certificate's identity is the SHA-256 of its DER (x5t#S256).
Every signature is made by signer.Signer: ECDSA raw R||S, RSA-PSS salt the digest length, ML-DSA and
SLH-DSA pure with an empty context, composites per draft-ietf-jose-pq-composite-sigs.
"""

import hashlib
import json
import logging
import re

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

from .codec import b64url
from .errors import GnapError
from .signer import SIGNING_ALGS, Signer, load_signer, private_pem
from .signer import jwk_thumbprint as signer_thumbprint

_log = logging.getLogger(__name__)

PROOFS = ("mtls", "httpsig", "jwsd")
# Every algorithm the client instance key can sign a key proof with (signer.SIGNING_ALGS).
SIGNING_ALGS = SIGNING_ALGS
CURVES = {"P-256": ec.SECP256R1(), "P-384": ec.SECP384R1(), "P-521": ec.SECP521R1()}
CERT_RE = re.compile(r"-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----")


class ClientKey:
    def __init__(self, proof, private_key, thumbprint, alg, kid, jwk=None, certificate_pem=None, tls_chain_pem=None,
                 signer=None):
        self.proof = proof
        self.private_key = private_key
        self.thumbprint = thumbprint
        self.alg = alg
        self.kid = kid
        self.jwk = jwk
        self.certificate_pem = certificate_pem
        self.tls_chain_pem = tls_chain_pem
        self.signer = signer

    def private_pem(self) -> str:
        if self.signer is not None:
            return private_pem(self.signer)
        return self.private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode("ascii")


def jwk_thumbprint(jwk: dict) -> str:
    """RFC 7638 SHA-256 thumbprint (AKP: alg, kty, pub)."""
    try:
        return signer_thumbprint(jwk)
    except ValueError as err:
        raise GnapError("config", f"a {jwk.get('kty')} key is not a GNAP client key this library loads") from err


def alg_of(jwk: dict) -> str:
    alg = jwk.get("alg")
    if isinstance(alg, str) and alg and alg != "none":
        return alg
    kty = jwk.get("kty")
    if kty == "EC":
        found = {"P-256": "ES256", "P-384": "ES384", "P-521": "ES512", "secp256k1": "ES256K"}.get(jwk.get("crv") or "")
        if not found:
            raise GnapError("config", f"the curve {jwk.get('crv') or '(none)'} has no signature algorithm")
        return found
    if kty == "RSA":
        return "RS256"
    if kty == "OKP":
        return "EdDSA"
    raise GnapError("config", f"a {kty} key is not a GNAP client key this library loads")


def client_signer(private_key, alg=None) -> Signer:
    """The signer for the client instance key: a PKCS#8 PEM, a private JWK, or a cryptography key.

    The algorithm follows from the key (RSA RS256, EC by its curve OID, Ed25519/Ed448 EdDSA,
    AKP its alg); alg chooses another one the key can sign (RSA: PS256, RS512, ...). RSA keys
    under 2048 bits, curves other than P-256, P-384, P-521 and secp256k1, and X25519/X448 are
    refused.
    """
    try:
        return load_signer(private_key, alg)
    except ValueError as err:
        raise GnapError("config", f"the client key cannot sign: {err}", cause=err) from err


def public_jwk_of(private_key, alg=None) -> dict:
    signer = private_key if isinstance(private_key, Signer) else client_signer(private_key, alg)
    jwk = dict(signer.public_jwk)
    jwk["alg"] = signer.alg
    jwk["kid"] = jwk_thumbprint(jwk)
    return jwk


def public_key_from_jwk(jwk: dict):
    kty = jwk.get("kty")
    try:
        if kty == "RSA":
            n = int.from_bytes(b64url_decode_strict(jwk["n"]), "big")
            e = int.from_bytes(b64url_decode_strict(jwk["e"]), "big")
            return rsa.RSAPublicNumbers(e, n).public_key()
        if kty == "EC":
            curve = CURVES[jwk["crv"]]
            x = int.from_bytes(b64url_decode_strict(jwk["x"]), "big")
            y = int.from_bytes(b64url_decode_strict(jwk["y"]), "big")
            return ec.EllipticCurvePublicNumbers(x, y, curve).public_key()
        if kty == "OKP":
            return ed25519.Ed25519PublicKey.from_public_bytes(b64url_decode_strict(jwk["x"]))
    except GnapError:
        raise
    except Exception as err:
        _log.debug("reading a %s public key raised: %r", kty, err)
        raise GnapError("signature", f"the key {jwk.get('kid') or ''} cannot be read", cause=err) from err
    raise GnapError("signature", f"the key {jwk.get('kid') or ''} cannot be read: unsupported {kty}")


def b64url_decode_strict(value: str) -> bytes:
    from .codec import b64url_canonical
    raw = b64url_canonical(value or "")
    if raw is None:
        raise GnapError("signature", "the JWS part is not base64url")
    return raw


def public_key_object(key: ClientKey) -> dict:
    if key.proof == "mtls":
        if not key.certificate_pem:
            raise GnapError("config", "mutual TLS needs the client certificate")
        return {"proof": "mtls", "cert": key.certificate_pem.strip()}
    if not key.jwk:
        raise GnapError("config", f"{key.proof} needs a JWK")
    jwk = {"kty": key.jwk["kty"]}
    for name in ("crv", "x", "y", "n", "e", "pub"):
        if key.jwk.get(name):
            jwk[name] = key.jwk[name]
    jwk["alg"] = key.alg
    jwk["kid"] = key.kid
    return {"proof": key.proof, "jwk": jwk}


def sign_raw(key: ClientKey, data: bytes) -> bytes:
    if key.signer is None:
        raise GnapError("config", "the client key has no signer")
    return key.signer.sign(data)


def spki(public_key) -> bytes:
    return public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def certificate_blocks(pem: str) -> list:
    return CERT_RE.findall(pem or "")


def fingerprint256(cert: x509.Certificate) -> str:
    digest = cert.fingerprint(hashes.SHA256())
    return ":".join(f"{byte:02X}" for byte in digest)


def load_client_key(private_key_pem: str, certificate_pem: str | None, proof: str | None, alg: str | None = None) -> ClientKey:
    """The client instance key from a PKCS#8 PEM or a private JWK (JSON), with alg (optional) checked against it."""
    signer = client_signer(private_key_pem, alg)
    jwk = public_jwk_of(signer)
    crypto_key = signer.key
    certificate = None
    if certificate_pem:
        try:
            certificate = x509.load_pem_x509_certificate(certificate_pem.encode("utf-8"))
        except Exception as err:
            raise GnapError("config", f"the certificate could not be read: {err}", cause=err) from err
        if crypto_key is None:
            raise GnapError("config", f"a certificate cannot be paired with a {signer.alg} key here")
        try:
            matches = spki(crypto_key.public_key()) == spki(certificate.public_key())
        except Exception:
            matches = False
        if not matches:
            raise GnapError("config", "the certificate is not the public half of the private key")
    chosen = proof or ("mtls" if certificate is not None else "httpsig")
    if chosen == "mtls" and certificate is None:
        raise GnapError("config", 'keyProof "mtls" needs certificate')
    if chosen == "mtls":
        blocks = certificate_blocks(certificate_pem or "")
        leaf = (blocks[0] if blocks else certificate_pem or "").strip() + "\n"
        chain_source = blocks if blocks else [certificate_pem or ""]
        tls_chain = "\n".join(block.strip() for block in chain_source) + "\n"
        # x5t#S256 is SHA-256 of the certificate DER.
        thumb = b64url(hashlib.sha256(certificate.public_bytes(serialization.Encoding.DER)).digest())
        return ClientKey("mtls", crypto_key, thumb, jwk["alg"], jwk["kid"], jwk, leaf, tls_chain, signer)
    return ClientKey(
        chosen, crypto_key, jwk["kid"], jwk["alg"], jwk["kid"], jwk,
        certificate_pem if certificate_pem else None, None, signer,
    )
