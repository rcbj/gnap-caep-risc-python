# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT

"""The one JWS algorithm table, and the two providers it chooses between.

Every JWS algorithm this library verifies or signs is a row of ``ALGORITHMS``, and the row's
``provider`` is the only place the code that runs it is chosen:

* ``standard``: joserfc (RFC 7515/7518/8037/8812/9864) parses the compact JWS, enforces ``crit``
  and the per-call algorithm allow-list, and signs and verifies with its own algorithm models
  over pyca/cryptography.
* ``iya``: this library's own code (``sigalgs.py`` verifies, ``signer.py`` signs), for the
  algorithms no released joserfc has: ML-DSA (RFC 9964), SLH-DSA and the composite ML-DSA
  algorithms of draft-ietf-jose-pq-composite-sigs. They are registered as joserfc
  ``JWSAlgModel``s, once, at import, so joserfc still parses the header, enforces ``crit`` and
  applies the allow-list for them; only the signature arithmetic is ours. joserfc has no AKP key
  type, so an AKP key is this module's ``IyaKey``, which joserfc's key lookup (``guess_key``)
  does not accept: for an ``iya`` row the compact JWS is still extracted and its header checked
  by joserfc, and the registered model is called with the key directly.

Moving a row to ``standard`` once joserfc releases it is one edit of its row here; ``expected``
names what has to be released first, and ``tests/test_jose_table.py`` lists every ``iya`` row.

The registry is a subclass with its OWN copy of joserfc's algorithm table, so registering the
``iya`` models never changes ``joserfc.jws.JWSRegistry`` for anything else in the process, and
it is written only here, at import (Python's import lock serialises that); nothing mutates it
per call. Each call builds a ``JWSRegistry`` instance whose ``algorithms`` allow-list is the one
algorithm the wrapper chose, which is how ``none``, HMAC and every unlisted name stay refused.
"""

from __future__ import annotations

import logging
from typing import NamedTuple

from joserfc import jws
from joserfc.errors import ExceededSizeError, InvalidKeyTypeError, UnsupportedAlgorithmError
from joserfc.jwk import ECKey, OKPKey, RSAKey
from joserfc.jws import JWSRegistry
from joserfc.jwa import JWSAlgModel
from joserfc.util import json_b64encode, urlsafe_b64decode, urlsafe_b64encode

_log = logging.getLogger(__name__)

STANDARD = "standard"
IYA = "iya"

_NO_RELEASE = "no joserfc release (1.8.0 is the latest) has it"
_PQ_KEYS = "joserfc with RFC 9964 AKP keys"


class Row(NamedTuple):
    kty: str
    provider: str
    # The library release that has to exist before an iya row can move to standard.
    expected: str | None = None


ALGORITHMS: dict[str, Row] = {
    "RS256": Row("RSA", STANDARD), "RS384": Row("RSA", STANDARD), "RS512": Row("RSA", STANDARD),
    "PS256": Row("RSA", STANDARD), "PS384": Row("RSA", STANDARD), "PS512": Row("RSA", STANDARD),
    "ES256": Row("EC", STANDARD), "ES384": Row("EC", STANDARD), "ES512": Row("EC", STANDARD),
    "ES256K": Row("EC", STANDARD),
    "EdDSA": Row("OKP", STANDARD),
    "Ed25519": Row("OKP", STANDARD),
    "ML-DSA-44": Row("AKP", IYA, f"{_PQ_KEYS} and ML-DSA; {_NO_RELEASE}"),
    "ML-DSA-65": Row("AKP", IYA, f"{_PQ_KEYS} and ML-DSA; {_NO_RELEASE}"),
    "ML-DSA-87": Row("AKP", IYA, f"{_PQ_KEYS} and ML-DSA; {_NO_RELEASE}"),
    "SLH-DSA-SHA2-128s": Row("AKP", IYA, f"{_PQ_KEYS} and SLH-DSA, and cryptography with SLH-DSA; {_NO_RELEASE}"),
    "SLH-DSA-SHAKE-128s": Row("AKP", IYA, f"{_PQ_KEYS} and SLH-DSA, and cryptography with SLH-DSA; {_NO_RELEASE}"),
    "ML-DSA-44-ES256": Row("AKP", IYA, f"{_PQ_KEYS} and the composites, once the JOSE draft is an RFC"),
    "ML-DSA-65-ES256": Row("AKP", IYA, f"{_PQ_KEYS} and the composites, once the JOSE draft is an RFC"),
    "ML-DSA-65-ES384": Row("AKP", IYA, f"{_PQ_KEYS} and the composites, once the JOSE draft is an RFC"),
    "ML-DSA-87-ES384": Row("AKP", IYA, f"{_PQ_KEYS} and the composites, once the JOSE draft is an RFC"),
    "ML-DSA-44-Ed25519": Row("AKP", IYA, f"{_PQ_KEYS} and the composites, once the JOSE draft is an RFC"),
    # -03 names, dropped in -07: no library is expected to add them.
    "ML-DSA-65-Ed25519": Row("AKP", IYA, "none expected: a draft -03 name"),
    "ML-DSA-87-Ed448": Row("AKP", IYA, "none expected: a draft -03 name"),
}


def provider(alg: str) -> str | None:
    row = ALGORITHMS.get(alg)
    return row.provider if row else None


def iya_rows() -> dict[str, str]:
    """Every algorithm still on this library's own code, with the release it waits for."""
    return {alg: row.expected or "" for alg, row in ALGORITHMS.items() if row.provider == IYA}


class IyaKey:
    """An AKP key for an ``iya`` row, in the shape joserfc's ``JWSAlgModel.check_key`` reads.

    ``verify_raw`` and ``sign_raw`` are this library's own code (sigalgs.py, signer.py)."""

    key_type = "AKP"

    def __init__(self, alg: str, verify_raw=None, sign_raw=None):
        self.alg = alg
        self.verify_raw = verify_raw
        self.sign_raw = sign_raw

    def check_use(self, _use: str) -> None:
        # The wrapper has already refused a key whose use is not sig (verify_compact_jws).
        return None

    def check_alg(self, alg: str) -> None:
        if alg != self.alg:
            raise InvalidKeyTypeError(f"This key is designed for algorithm '{self.alg}'")


class IyaAlgorithm(JWSAlgModel):
    """A joserfc algorithm model whose arithmetic is this library's own (an ``iya`` row)."""

    key_type = "AKP"
    algorithm_type = "JWS"
    algorithm_location = "sig"

    def __init__(self, name: str):
        self.name = name
        self.description = f"{name} (gnap-caep-risc's own implementation)"
        self.recommended = False

    def check_key(self, key) -> None:
        """Only this library's AKP key for this very algorithm; a refusal is joserfc's own error."""
        if not isinstance(key, IyaKey) or key.alg != self.name:
            raise InvalidKeyTypeError(f"Algorithm '{self.name}' requires its own '{self.key_type}' key")

    def sign(self, msg: bytes, key: IyaKey) -> bytes:
        if key.sign_raw is None:
            raise InvalidKeyTypeError(f"the {self.name} key is not a private key")
        return key.sign_raw(msg)

    def verify(self, msg: bytes, sig: bytes, key: IyaKey) -> bool:
        if key.verify_raw is None:
            return False
        try:
            return bool(key.verify_raw(msg, sig))
        except Exception:
            return False


# The largest encoded segment accepted (base64url octets, as joserfc measures them).
# A header: an x5c chain of ML-DSA-87 certificates (about 7.5 KB of DER each) is about 10 KB
# of base64 per certificate, and 64 KiB holds a chain of four with room to spare.
MAX_HEADER_OCTETS = 64 * 1024
# A payload: a Security Event Token or an ID token; 1 MiB is far above any iya-sts issues.
MAX_PAYLOAD_OCTETS = 1024 * 1024
# A signature: SLH-DSA-SHA2-128s is 7856 octets (10475 encoded), the largest composite
# 4627 + 139; 16 KiB holds every algorithm in the table.
MAX_SIGNATURE_OCTETS = 16 * 1024


class SizeRefused(ValueError):
    """A segment over its MAX_*_OCTETS limit."""


class _Registry(JWSRegistry):
    # Its own copies: registering an iya model here leaves joserfc's JWSRegistry untouched.
    algorithms = dict(JWSRegistry.algorithms)
    recommended = list(JWSRegistry.recommended)
    # Every limit is set here, on purpose; joserfc's defaults (512, 128000 and 1024) are for
    # classical tokens. See MAX_*_OCTETS.
    max_header_length = None  # set below, from the module's constants
    max_payload_length = None
    max_signature_length = None

    def get_alg(self, name: str) -> JWSAlgModel:
        """joserfc's lookup, without its SecurityWarning on EdDSA (RFC 9864 deprecates the name).

        iya-sts signs EdDSA, so the table lists it on purpose; joserfc's warning is for a caller
        that did not choose. Its allow-list check is kept: a registry built here always names one
        algorithm, so the not-allowed refusal is joserfc's own."""
        if name not in self.algorithms:
            raise UnsupportedAlgorithmError(f"Algorithm of '{name}' is not supported")
        if not self.allowed or name not in self.allowed:
            raise UnsupportedAlgorithmError(f"Algorithm of '{name}' is not allowed")
        return self.algorithms[name]


_Registry.max_header_length = MAX_HEADER_OCTETS
_Registry.max_payload_length = MAX_PAYLOAD_OCTETS
_Registry.max_signature_length = MAX_SIGNATURE_OCTETS

for _alg, _row in ALGORITHMS.items():
    if _row.provider == IYA:
        _Registry.register(IyaAlgorithm(_alg))
    elif _alg not in _Registry.algorithms:  # pragma: no cover - a joserfc that dropped one
        raise ImportError(f"joserfc has no {_alg}; pin a joserfc that does (pyproject.toml)")
del _alg, _row


def registry(alg: str) -> JWSRegistry:
    """A registry whose allow-list is the one algorithm the wrapper chose."""
    return _Registry(algorithms=[alg], strict_check_header=False)


def model(alg: str) -> JWSAlgModel:
    return registry(alg).get_alg(alg)


def public_key(jwk: dict):
    """joserfc's key for a classical public JWK (only its key members: the wrapper checked the rest)."""
    members = {"RSA": ("kty", "n", "e"), "EC": ("kty", "crv", "x", "y"), "OKP": ("kty", "crv", "x")}[jwk["kty"]]
    public = {name: jwk[name] for name in members}
    cls = {"RSA": RSAKey, "EC": ECKey, "OKP": OKPKey}[jwk["kty"]]
    try:
        return cls.import_key(public)
    except Exception as err:
        # joserfc's own words stay out of what a caller sees (they are logged at debug).
        _log.debug("joserfc refused a %s key: %r", jwk["kty"], err)
        from .sigalgs import KeyRefused

        raise KeyRefused(f"the {jwk['kty']} key cannot be imported") from err


def private_key(kty: str, native):
    """joserfc's key around a pyca/cryptography private key this library has already loaded."""
    cls = {"RSA": RSAKey, "EC": ECKey, "OKP": OKPKey}[kty]
    return cls(native, native)


def extract(token: str, alg: str):
    """joserfc's parse of a compact JWS, with its header checked (crit, b64, member types).

    Raises SizeRefused for a segment over its limit, and ValueError, with a fixed message, for
    anything else joserfc refuses or raises; joserfc's detail is logged at debug."""
    reg = registry(alg)
    try:
        obj = jws.extract_compact(token.encode("ascii"), registry=reg)
        reg.check_header(obj.headers())
    except ExceededSizeError as err:
        _log.debug("joserfc refused the token's size: %r", err)
        raise SizeRefused("the token is larger than this client accepts") from err
    except Exception as err:
        _log.debug("joserfc refused the token's header: %r", err)
        raise ValueError("the token's header is not one this client accepts") from err
    return obj


def validate(obj, alg: str, key) -> bool:
    """True when the extracted JWS verifies with key (joserfc's key, or an IyaKey). Never raises."""
    try:
        reg = registry(alg)
        if isinstance(key, IyaKey):
            alg_model = reg.get_alg(obj.headers()["alg"])
            alg_model.check_key(key)
            signing_input = obj.segments["header"] + b"." + obj.segments["payload"]
            return bool(alg_model.verify(signing_input, urlsafe_b64decode(obj.segments["signature"]), key))
        return bool(jws.validate_compact(obj, key, registry=reg))
    except Exception as err:  # a refused key or header is a miss, as sigalgs' verify() has always been
        _log.debug("the %s signature did not verify: %r", alg, err)
        return False


def verify_raw(alg: str, key, data: bytes, signature: bytes) -> bool:
    """The row's algorithm model over raw octets (RFC 9421 uses JWS algorithms this way). Never raises."""
    try:
        alg_model = model(alg)
        alg_model.check_key(key)
        return bool(alg_model.verify(data, signature, key))
    except Exception:
        return False


def sign_raw(alg: str, key, data: bytes) -> bytes:
    """The row's algorithm model signing raw octets."""
    alg_model = model(alg)
    alg_model.check_key(key)
    return alg_model.sign(data, key)


def sign_compact(header: dict, payload: bytes, alg: str, key) -> str:
    """A compact JWS. joserfc serialises and signs a standard row; an iya row's header is still
    checked and encoded by joserfc and its registered model signs."""
    reg = registry(alg)
    if not isinstance(key, IyaKey):
        return jws.serialize_compact(header, payload, key, registry=reg)
    reg.check_header(header)
    alg_model = reg.get_alg(header["alg"])
    alg_model.check_key(key)
    signing_input = json_b64encode(header) + b"." + urlsafe_b64encode(payload)
    return (signing_input + b"." + urlsafe_b64encode(alg_model.sign(signing_input, key))).decode("ascii")
