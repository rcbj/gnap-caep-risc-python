# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT

"""Wires the shared ``iya_pep`` package into this GNAP client.

The PEP knows no GNAP. This module fills the ``pep`` section's defaults,
refuses a key this library already holds, and turns a grant's person into
the PEP's subject. ``pdpUrl`` is the grant endpoint's realm, not
``idTokenIssuer``. The engine is not vendored: import ``iya_pep``.
"""

from pathlib import Path
from urllib.parse import urlsplit

from .errors import GnapError

POLICIES_CHANGED_EVENT = "urn:iya:sts:secevent:event-type:pep-policies-changed"

_SAME_KEY = "pep.assertionKey is the GNAP client instance key (privateKey); the PEP needs a key of its own"


def default_pdp_url(grant_endpoint: str) -> str:
    """The iya-sts base a GNAP grant endpoint belongs to, realm prefix kept.

    ``https://sts/realm/acme/gnap`` and ``https://sts/realm/acme/as/gnap``
    both give ``https://sts/realm/acme``. ``https://sts/gnap`` gives
    ``https://sts``. An unparseable URL gives ``""``.
    """
    try:
        parts = urlsplit(grant_endpoint or "")
    except Exception:
        return ""
    if not parts.scheme or not parts.hostname:
        return ""
    origin = f"{parts.scheme}://{parts.netloc}"
    segments = [part for part in (parts.path or "").split("/") if part]
    if len(segments) >= 2 and segments[0] == "realm" and segments[1]:
        return f"{origin}/realm/{segments[1]}"
    return origin


def subject_id(person) -> str:
    """The id iya-sts's PIP resolves.

    A non-empty ``uid`` from the ``account`` identifier, else the assertion's
    ``username`` claim, else ``preferred_username``, else ``sub``. Empty
    values are skipped until ``sub``, which is kept even when empty.
    """
    uid = getattr(person, "uid", None)
    if isinstance(uid, str) and uid:
        return uid
    claims = getattr(person, "claims", None) or {}
    username = claims.get("username") if isinstance(claims, dict) else None
    if isinstance(username, str) and username:
        return username
    preferred = getattr(person, "preferred_username", None)
    if isinstance(preferred, str) and preferred:
        return preferred
    sub = getattr(person, "sub", None)
    return sub if isinstance(sub, str) else ""


def subject_for(person):
    """The PEP's subject for the person a GNAP grant names. No request header is read."""
    iya_pep = _package()
    claims = getattr(person, "claims", None) or {}
    properties = dict(claims) if isinstance(claims, dict) else {}
    return iya_pep.Subject.user(subject_id(person), properties)


def wants_events(pep) -> bool:
    """Whether a receiver given this PEP asks for ``pep-policies-changed``."""
    if pep is None:
        return False
    config = pep.config() if callable(getattr(pep, "config", None)) else getattr(pep, "config", None)
    if config is None:
        return False
    return _mode_name(config) == "local" or _number(_field(config, "permit_cache_ms", "permitCacheMs")) > 0


def policies_changed_event() -> str:
    try:
        iya_pep = _package()
    except GnapError:
        return POLICIES_CHANGED_EVENT
    found = getattr(iya_pep, "POLICIES_CHANGED_EVENT", None)
    if not found:
        pep_cls = getattr(iya_pep, "Pep", None)
        found = getattr(pep_cls, "POLICIES_CHANGED_EVENT", None) if pep_cls else None
    return found or POLICIES_CHANGED_EVENT


def build(section, grant_endpoint, application, signals, tls_ca, base_dir, client_key):
    """Build the PEP from the configuration's ``pep`` section. Sends nothing."""
    if not isinstance(section, dict):
        raise GnapError("config", "pep must be an object")
    iya_pep = _package()
    mapped = dict(section)
    if "signals" not in mapped:
        mapped["signals"] = bool(signals)
    if "tlsCa" not in mapped and isinstance(tls_ca, str) and "-----BEGIN" in tls_ca:
        mapped["tlsCa"] = tls_ca
    key = mapped.get("assertionKey")
    if isinstance(key, str) and key and not Path(key).is_absolute():
        base = Path(base_dir) if base_dir else Path(".")
        mapped["assertionKey"] = str((base / key).resolve())
    try:
        config = _from_json(iya_pep, mapped, default_pdp_url(grant_endpoint), application or "")
        pep = _new_pep(iya_pep, config)
    except GnapError:
        raise
    except Exception as err:
        raise GnapError("config", _detail(err), cause=err) from err
    # Fails closed: a thumbprint that cannot be computed, on either side,
    # refuses the configuration rather than skipping the comparison.
    client_thumb = _client_thumbprint(iya_pep, client_key)
    pep_thumb = _pep_thumbprint(pep)
    if not pep_thumb:
        raise GnapError("config", "the PEP key's thumbprint could not be computed, so it cannot be compared with the client key")
    if client_thumb == pep_thumb:
        raise GnapError("config", _SAME_KEY)
    return pep


def deny(why):
    return _package().Decision.deny(why)


def unavailable(why):
    return _package().Decision.unavailable(why)


def make_access(action, resource_type, resource_id, action_properties=None, resource_properties=None, context=None):
    """An access the package's ``decide`` accepts. Properties are set only when given."""
    iya_pep = _package()
    access = _construct_access(iya_pep, action, resource_type or "", resource_id or "")
    _put(access, "action_properties", "actionProperties", action_properties)
    _put(access, "resource_properties", "resourceProperties", resource_properties)
    _put(access, "context", "context", context)
    return access


def decision_why(decision) -> str:
    why = getattr(decision, "why", None)
    why = why() if callable(why) else why
    return "" if why is None else str(why)


def decision_kind(decision) -> str:
    kind = getattr(decision, "kind", None)
    kind = kind() if callable(kind) else kind
    if kind is None:
        return ""
    name = getattr(kind, "name", None) or getattr(kind, "value", None) or kind
    return str(name).split(".")[-1]


def is_permit(decision) -> bool:
    flag = getattr(decision, "is_permit", None) or getattr(decision, "isPermit", None)
    if callable(flag):
        return bool(flag())
    if isinstance(flag, bool):
        return flag
    return decision_kind(decision).lower() == "permit"


def decision_http_status(decision) -> int:
    """200 only for a Permit. Every other answer, including Unavailable, is 403."""
    return 200 if is_permit(decision) else 403


def on_policy_event(pep, payload):
    for name in ("on_policy_event", "onPolicyEvent"):
        fn = getattr(pep, name, None)
        if callable(fn):
            return fn(payload if payload is not None else {})
    return None


def event_stream(name: str):
    """``REQUESTED``, ``EXCLUDED`` or ``DOWN``, as the package's enum when it has one."""
    wanted = (name or "").lower()
    try:
        iya_pep = _package()
    except GnapError:
        return wanted
    enum = getattr(iya_pep, "EventStream", None)
    if enum is None:
        return wanted
    for candidate in (name, name.upper(), name.capitalize(), name.lower(), wanted):
        if candidate and hasattr(enum, candidate):
            return getattr(enum, candidate)
    return wanted


def set_event_stream(pep, state):
    for name in ("set_event_stream", "setEventStream"):
        fn = getattr(pep, name, None)
        if callable(fn):
            fn(state)
            return
    raise AttributeError("the PEP has no set_event_stream")


def status_view(pep) -> dict:
    """The camelCase fields ``GET /live-status`` and the live script read."""
    if pep is None:
        return {}
    raw = pep.status() if callable(getattr(pep, "status", None)) else getattr(pep, "status", None)
    mode = _field(raw, "mode")
    return {
        "mode": _mode_name_of(mode) if mode is not None else _mode_name(pep.config() if callable(getattr(pep, "config", None)) else None),
        "registered": bool(_field(raw, "registered")),
        "holdsPolicy": bool(_field(raw, "holds_policy", "holdsPolicy")),
        "policyCount": _number(_field(raw, "policy_count", "policyCount")),
        "eventsReceived": _number(_field(raw, "events_received", "eventsReceived")),
        "syncToken": _field(raw, "sync_token", "syncToken") or "",
        "lastError": _field(raw, "last_error", "lastError") or "",
    }


# How to enable the PEP, named by the refusal below. iya-pep is the optional
# ``pep`` extra, as Rust's ``pep`` feature is optional.
INSTALL_HINT = (
    'install the optional iya-pep package: pip install "gnap-caep-risc[pep]" '
    '-r requirements-pep.txt (the exact iya-pep-python commit this library is tested with)'
)


def _package():
    try:
        import iya_pep
    except ImportError as err:
        raise GnapError("config", "pep is configured, and the iya-pep package is not installed: " + INSTALL_HINT, cause=err) from err
    return iya_pep


def _from_json(iya_pep, section, pdp_url, application):
    factory = getattr(iya_pep, "PepConfig", None)
    fn = None if factory is None else (getattr(factory, "from_json", None) or getattr(factory, "fromJson", None))
    if not callable(fn):
        raise GnapError("config", "iya-pep has no PepConfig.from_json")
    try:
        return fn(section, pdp_url, application)
    except TypeError:
        return fn(section, default_pdp_url=pdp_url, default_application=application)


def _new_pep(iya_pep, config):
    pep_cls = getattr(iya_pep, "Pep", None)
    if pep_cls is None:
        raise GnapError("config", "iya-pep has no Pep")
    create = getattr(pep_cls, "create", None)
    if callable(create):
        try:
            return create(config)
        except TypeError:
            pass
    return pep_cls(config)


def _construct_access(iya_pep, action, resource_type, resource_id):
    access_cls = iya_pep.Access
    of = getattr(access_cls, "of", None)
    if callable(of):
        try:
            return of(action, resource_type, resource_id)
        except TypeError:
            pass
    try:
        return access_cls(action, resource_type, resource_id)
    except TypeError:
        pass
    try:
        return access_cls(action=action, resource_type=resource_type, resource_id=resource_id)
    except TypeError:
        return access_cls(action=action, resourceType=resource_type, resourceId=resource_id)


def _put(obj, snake, camel, value):
    if value is None:
        return
    if hasattr(obj, snake):
        setattr(obj, snake, value)
    elif hasattr(obj, camel):
        setattr(obj, camel, value)


def _client_thumbprint(iya_pep, client_key):
    """The client key's RFC 7638 thumbprint from the package's ``iya_pep.jwk_thumbprint``,
    the helper Rust's library calls. Never None: a key with no JWK, or one
    the helper cannot read, refuses the configuration."""
    jwk = getattr(client_key, "jwk", None) if client_key is not None else None
    if not isinstance(jwk, dict) or not jwk:
        raise GnapError("config", "the client key has no public JWK, so it cannot be compared with pep.assertionKey")
    try:
        found = iya_pep.jwk_thumbprint(jwk)
    except Exception as err:
        # A helper that fails refuses the configuration: it no longer falls
        # back to a local copy, and it never skips the comparison.
        raise GnapError("config", "the client key's thumbprint could not be computed, so it cannot be compared with pep.assertionKey", cause=err) from err
    if not isinstance(found, str) or not found:
        raise GnapError("config", "the client key's thumbprint could not be computed, so it cannot be compared with pep.assertionKey")
    return found


def _pep_thumbprint(pep):
    for name in ("key_thumbprint", "keyThumbprint"):
        fn = getattr(pep, name, None)
        if callable(fn):
            try:
                found = fn()
            except Exception:
                return None
            return found if isinstance(found, str) else None
    return None


def _detail(err) -> str:
    detail = getattr(err, "detail", None)
    if callable(detail):
        try:
            detail = detail()
        except Exception:
            detail = None
    text = detail if isinstance(detail, str) and detail.strip() else str(err)
    return text.strip() or "the PEP rejected the configuration"


def _field(obj, *names):
    if obj is None:
        return None
    for name in names:
        if isinstance(obj, dict) and name in obj:
            return obj[name]
        if hasattr(obj, name):
            return getattr(obj, name)
    return None


def _number(value) -> int:
    if isinstance(value, bool) or value is None:
        return 0
    if isinstance(value, (int, float)):
        return int(value)
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _mode_name(config) -> str:
    if config is None:
        return ""
    return _mode_name_of(_field(config, "mode"))


def _mode_name_of(mode) -> str:
    if mode is None:
        return "local"
    for attr in ("value", "as_string", "asString", "name"):
        if hasattr(mode, attr):
            raw = getattr(mode, attr)
            raw = raw() if callable(raw) else raw
            if isinstance(raw, str) and raw:
                return _mode_text(raw)
    return _mode_text(str(mode))


def _mode_text(text: str) -> str:
    lowered = text.lower()
    if "central" in lowered:
        return "central"
    if "local" in lowered:
        return "local"
    return lowered
