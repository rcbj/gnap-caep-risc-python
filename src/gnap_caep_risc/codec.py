# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT

"""Base64 and the small JSON shape this client sends. Bodies are signed as the exact bytes sent."""

import base64
import hashlib
import hmac
import json


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(value: str) -> bytes:
    pad = "=" * ((4 - len(value) % 4) % 4)
    return base64.urlsafe_b64decode(value + pad)


def b64url_canonical(value) -> bytes | None:
    """The octets of an unpadded base64url value, or None when it is not the one encoding of them.

    Refuses padding, characters outside the URL-safe alphabet, a length of 1 mod 4, and spare
    low bits in the last character (a value whose re-encoding differs from it)."""
    if not isinstance(value, str) or len(value) % 4 == 1:
        return None
    if not all(c.isascii() and (c.isalnum() or c in "-_") for c in value):
        return None
    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except Exception:
        return None
    return raw if b64url(raw) == value else None


def b64std(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def dumps(value) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


def timing_equal(a: str, b: str) -> bool:
    left = a.encode("utf-8")
    right = b.encode("utf-8")
    return len(left) == len(right) and hmac.compare_digest(left, right)


def is_number(value) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)
