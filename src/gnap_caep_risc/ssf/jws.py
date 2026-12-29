# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT

"""Verify a Security Event Token or an ID token. The key is chosen by kid. none and HMAC are refused.

Every algorithm sigalgs verifies: RSA, ECDSA (with ES256K), EdDSA on Ed25519 and Ed448, ML-DSA,
SLH-DSA and composite ML-DSA. The key must fit the algorithm (kty, crv, and alg for AKP keys).

This wrapper is the policy (the allow-list, no crit, the key by kid from the published keys, the
key's fit); joserfc then parses the compact JWS with a registry allowing only the token's alg,
checks its header, and the row's provider (jose.ALGORITHMS) verifies the signature.
"""

import json
import logging

from .. import jose
from ..errors import GnapError
from ..codec import b64url_canonical
from ..sigalgs import JWS_ALGS, KeyRefused, jws_key, key_fits

_log = logging.getLogger(__name__)

ALGS = {alg: {"kty": kty} for alg, kty in JWS_ALGS.items()}
SUPPORTED_JWS_ALGS = list(ALGS)


def _b64(value: str, what: str) -> bytes:
    raw = b64url_canonical(value or "")
    if raw is None:
        raise GnapError("signature", f"the JWS {what} is not base64url")
    return raw


def verify_compact_jws(token: str, keys) -> dict:
    """The verified header and payload. Every failure is a GnapError with code "signature"."""
    try:
        return _verify_compact_jws(token, keys)
    except GnapError:
        raise
    except Exception as err:
        _log.debug("verify_compact_jws raised: %r", err)
        raise GnapError("signature", "the token's signature does not verify against the published keys",
                        cause=err) from err


def _verify_compact_jws(token: str, keys) -> dict:
    if not isinstance(token, str):
        raise GnapError("signature", "the token is not a compact JWS")
    parts = token.split(".")
    if len(parts) != 3 or not parts[0] or not parts[1] or not parts[2]:
        raise GnapError("signature", "the token is not a compact JWS")
    header_b, payload_b, sig_b = parts
    # The limits are on the encoded segments, checked before anything is decoded or parsed.
    if (len(header_b) > jose.MAX_HEADER_OCTETS or len(payload_b) > jose.MAX_PAYLOAD_OCTETS
            or len(sig_b) > jose.MAX_SIGNATURE_OCTETS):
        raise GnapError("signature", "the token is larger than this client accepts")
    try:
        header = json.loads(_b64(header_b, "header").decode("utf-8"))
        payload = json.loads(_b64(payload_b, "payload").decode("utf-8"))
    except GnapError:
        raise
    except Exception as err:
        raise GnapError("signature", "the token's header or payload is not JSON", cause=err) from err
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise GnapError("signature", "the token's header or payload is not a JSON object")
    alg = str(header.get("alg") or "")
    spec = ALGS.get(alg)
    if not spec:
        raise GnapError("signature", f"the token is signed with {alg or '(no alg)'}, which this client does not verify ({', '.join(SUPPORTED_JWS_ALGS)})")
    if "crit" in header:
        raise GnapError("signature", "the token's header has a crit member this client does not understand")
    kid = header.get("kid") if isinstance(header.get("kid"), str) else None
    candidates = [
        key for key in keys
        if (kid is None or key.get("kid") == kid)
        and key.get("kty") == spec["kty"]
        and (not key.get("use") or key.get("use") == "sig")
        and (not key.get("alg") or key.get("alg") == alg)
        and key_fits(key, alg)
    ]
    if not candidates:
        suffix = f" with kid {kid}" if kid else ""
        raise GnapError("signature", f"no {spec['kty']} signing key for {alg}{suffix} was published")
    _b64(sig_b, "signature")
    try:
        extracted = jose.extract(token, alg)
    except jose.SizeRefused as err:
        raise GnapError("signature", "the token is larger than this client accepts", cause=err) from err
    except Exception as err:
        raise GnapError("signature", "the token's header is not one this client accepts", cause=err) from err
    for jwk in candidates:
        try:
            key = jws_key(jwk, alg)
        except Exception as err:
            # Only this library's own reasons (KeyRefused) are shown; a dependency's text is logged.
            if isinstance(err, KeyRefused):
                reason = str(err)
            else:
                _log.debug("reading the %s key raised: %r", alg, err)
                reason = "it cannot be imported"
            raise GnapError("signature", f"the key {jwk.get('kid') or ''} cannot be read: {reason}", cause=err) from err
        try:
            verified = key.verify_compact(extracted)
        except Exception as err:  # verify_compact never raises; nothing may escape here either
            _log.debug("verifying with %s raised: %r", alg, err)
            verified = False
        if verified:
            return {"header": header, "payload": payload}
    raise GnapError("signature", "the token's signature does not verify against the published keys")
