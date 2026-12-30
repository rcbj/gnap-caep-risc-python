# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT

"""Detached JWS key proof, RFC 9635 section 7.3.3. The signature covers headerB64 + '.' + payload, not a second encoding.

The JWS payload is the SHA-256 of the body (empty when there is none), so the proof is an
ordinary compact JWS: joserfc serialises and signs it (jose.sign_compact), or, for an iya row,
encodes the header and calls this library's registered algorithm model.
"""

import time

from .codec import b64url, sha256
from .errors import GnapError
from .httpsig import _href


def ath_of(token: str) -> str:
    return b64url(sha256(token.encode("ascii")))


def detached_jws(key, method, url, body=None, token=None, created=None) -> str:
    header = {
        "typ": "gnap-binding-jwsd",
        "alg": key.alg,
        "kid": key.kid,
        "htm": method.upper(),
        "uri": _href(url),
        "created": int(time.time()) if created is None else created,
    }
    if token:
        header["ath"] = ath_of(token)
    if key.signer is None:
        raise GnapError("config", "the client key has no signer")
    payload = sha256(body.encode("utf-8")) if body else b""
    return key.signer.sign_compact(header, payload)
