# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT

"""Which local sessions belong to which person and which provider session."""

import logging
import threading

from ..token_cache import MemoryRecordStore, SealedCache, slot_key, warn_once


NAMESPACE = "gnap-caep-risc/sessions"
_log = logging.getLogger("gnap_caep_risc")


class TrackedSession:
    def __init__(self, local_id, person=None, email=None, idp_session=None, expires_at=None):
        self.local_id = local_id
        self.person = person
        self.email = email
        self.idp_session = idp_session
        self.expires_at = expires_at

    def __repr__(self):
        # The local id is the application's session handle: only a short hash of it is shown.
        shown = None if self.local_id is None else slot_key(None, self.local_id)[:12]
        return f"TrackedSession(local_id=<sha256:{shown}>, idp_session={'<set>' if self.idp_session else None})"

    __str__ = __repr__


def _epoch(value):
    """Milliseconds, matching Date.now() and a grant's expires_at."""
    if value is None:
        return None
    if hasattr(value, "timestamp"):
        return value.timestamp() * 1000
    return value


def _names(entry):
    return [("sub", entry.get("person")), ("email", entry.get("email")), ("sid", entry.get("idp_session"))]


def _tracked(entry):
    return TrackedSession(entry.get("local_id"), entry.get("person"), entry.get("email"), entry.get("idp_session"),
                          entry.get("expires_at"))


class MemorySessionIndex:
    """The application's sessions by person, email and provider session.

    Each session is a sealed entry (AES-256-GCM) under an HMAC of its local id, in a store of
    records, with secondary indexes by HMAC of the person, the email and the provider session
    (see token_cache.py and docs/session-state.md). By default the store is this process's memory
    and the key is random, made when the index is built.

    store: a record store (get/set/delete, optionally compare_and_set, and slots() for
    snapshot()) that several processes share, so a Shared Signals event received by one removes
    the session for all; give it a cache_key_provider, or its entries stay unencrypted (one
    warning per process). Indexes built over the same MemoryRecordStore object share its random
    key, so they open each other's entries. absolute_lifetime_ms (default 30 days) and idle_timeout_ms (default 0: off) are
    checked at every read, beside the session's own expires_at; 0 turns one off. The idle
    timeout is off by default because the receiver's lookups are not a use: an entry the
    application never reads would otherwise expire, and a later revocation could not find it. get() is a use.
    The absolute lifetime also ends the entry of a session that has no end of its own (no
    expires_at): after 30 days it is dropped, and a later event no longer finds it.
    max_sessions bounds the built-in store at the insert: an ended entry goes first, then
    the oldest, found from the store's own order of ends and of creation (nothing is decrypted).

    Thread-safe: every write is a compare-and-set.
    """

    def __init__(self, max_sessions=100_000, store=None, cache_key_provider=None, idle_timeout_ms=None,
                 absolute_lifetime_ms=None, namespace=NAMESPACE, clock=None):
        if store is None:
            store = MemoryRecordStore()
        if cache_key_provider is None and isinstance(store, MemoryRecordStore):
            cache_key_provider = store.key_provider()
        elif cache_key_provider is None:
            warn_once(_log, "gnap_caep_risc.session_index.unencrypted",
                         "gnap_caep_risc: the session index store you supplied keeps sessions unencrypted; "
                         "pass cache_key_provider= to seal them")
        self._cache = SealedCache(store, key_provider=cache_key_provider, namespace=namespace,
                                  idle_timeout_ms=0 if idle_timeout_ms is None else idle_timeout_ms,
                                  absolute_lifetime_ms=absolute_lifetime_ms,
                                  index=_names, clock=clock)
        self._max = max_sessions
        self._bound = threading.Lock()

    def __repr__(self):
        return f"MemorySessionIndex({self._cache!r})"

    __str__ = __repr__

    @property
    def cache(self):
        return self._cache

    def add(self, session: TrackedSession):
        expires = _epoch(session.expires_at)
        entry = {
            "local_id": session.local_id, "person": session.person,
            "email": session.email.lower() if isinstance(session.email, str) else session.email,
            "idp_session": session.idp_session, "expires_at": expires,
        }
        with self._bound:
            self._make_room(session.local_id)
            self._cache.set(session.local_id, entry, expires_at=None if expires is None else expires / 1000)

    def _make_room(self, local_id):
        store = self._cache.store
        if not isinstance(store, MemoryRecordStore) or len(self._cache) < self._max:
            return
        if store.get(self._cache.slot(local_id)) is not None:
            return  # a replacement takes no more room
        while len(self._cache) >= self._max:  # constant work per insert, by creation order
            # An ended entry goes first (the store orders ends in a heap), then the oldest.
            oldest = store.expired_entry(self._cache.now()) or store.oldest_entry()
            if oldest is None:
                break
            if not self._cache.delete_slot(oldest):
                store.delete(oldest)  # already gone or unreadable: make sure it leaves the order

    def _entry_slots(self):
        lister = getattr(self._cache.store, "slots", None)
        if not callable(lister):
            return []
        return [slot for slot in lister() if not slot.startswith("i.")]

    def remove(self, local_id):
        self._cache.delete(local_id)

    def get(self, local_id):
        entry = self._cache.get(local_id)
        return None if entry is None else _tracked(entry)

    def snapshot(self):
        """Every live session. Needs a store that can list its slots (the built-in one can)."""
        out = []
        for slot in self._entry_slots():
            entry, _version = self._cache._checked(slot, touch=False)
            if entry is not None:
                out.append(_tracked(entry))
        return out

    def _find(self, kind, value):
        if not value:
            return []
        return [entry["local_id"] for entry in self._cache.entries_by(kind, value) if entry.get("local_id")]

    def by_person(self, person):
        return self._find("sub", person)

    def by_email(self, email):
        return self._find("email", email.lower() if isinstance(email, str) else email)

    def by_idp_session(self, idp_session):
        return self._find("sid", idp_session)


def tracked_from_person(local_id, person, expires_at=None) -> TrackedSession:
    """The session a sign-in tracks. The email is recorded only when the person's claims carry
    email_verified true, so an event naming an email never ends the session of someone who
    merely claimed it."""
    return TrackedSession(
        local_id,
        getattr(person, "sub", None) if not isinstance(person, dict) else person.get("sub"),
        _verified_email(person),
        (getattr(person, "sid", None) if not isinstance(person, dict) else person.get("sid")) or None,
        expires_at,
    )


def _verified_email(person):
    if isinstance(person, dict):
        claims = person.get("claims") if isinstance(person.get("claims"), dict) else {}
        verified = person.get("email_verified") is True or claims.get("email_verified") is True
        email = person.get("email")
    else:
        claims = getattr(person, "claims", None)
        claims = claims if isinstance(claims, dict) else {}
        verified = getattr(person, "email_verified", False) is True or claims.get("email_verified") is True
        email = getattr(person, "email", None)
    return email if verified and isinstance(email, str) and email else None

