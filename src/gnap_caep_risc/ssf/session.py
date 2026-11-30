# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT

"""Which local sessions belong to which person and which provider session."""

import threading
import time


class TrackedSession:
    def __init__(self, local_id, person=None, email=None, idp_session=None, expires_at=None):
        self.local_id = local_id
        self.person = person
        self.email = email
        self.idp_session = idp_session
        self.expires_at = expires_at


def _epoch(value):
    """Milliseconds, matching Date.now() and a grant's expires_at."""
    if value is None:
        return None
    if hasattr(value, "timestamp"):
        return value.timestamp() * 1000
    return value


class MemorySessionIndex:
    """One process's memory, bounded: expired sessions go first, then the oldest.

    Thread-safe: the receiver's poll thread looks sessions up while request
    threads add and remove them, and a lookup also drops expired entries, so
    every method holds one lock. A replacement index must be thread-safe too.
    """

    def __init__(self, max_sessions=100_000):
        self._sessions = {}
        self._max = max_sessions
        self._lock = threading.RLock()

    def add(self, session: TrackedSession):
        with self._lock:
            self._add(session)

    def _add(self, session: TrackedSession):
        if len(self._sessions) >= self._max and session.local_id not in self._sessions:
            now = time.time() * 1000
            for key, value in list(self._sessions.items()):
                if value.expires_at is not None and value.expires_at <= now:
                    del self._sessions[key]
            while len(self._sessions) >= self._max:
                oldest = next(iter(self._sessions), None)
                if oldest is None:
                    break
                del self._sessions[oldest]
        self._sessions[session.local_id] = TrackedSession(
            session.local_id, session.person,
            session.email.lower() if isinstance(session.email, str) else session.email,
            session.idp_session, _epoch(session.expires_at),
        )

    def remove(self, local_id):
        with self._lock:
            self._sessions.pop(local_id, None)

    def get(self, local_id):
        with self._lock:
            return self._get(local_id)

    def _get(self, local_id):
        session = self._sessions.get(local_id)
        if session is None:
            return None
        if session.expires_at is not None and session.expires_at <= time.time() * 1000:
            del self._sessions[local_id]
            return None
        return session

    def snapshot(self):
        with self._lock:
            return self._snapshot()

    def _snapshot(self):
        now = time.time() * 1000
        out = []
        for key, value in list(self._sessions.items()):
            if value.expires_at is not None and value.expires_at <= now:
                del self._sessions[key]
                continue
            out.append(value)
        return out

    def _find(self, match):
        with self._lock:
            return self._find_held(match)

    def _find_held(self, match):
        now = time.time() * 1000
        out = []
        for key, value in list(self._sessions.items()):
            if value.expires_at is not None and value.expires_at <= now:
                del self._sessions[key]
                continue
            if match(value):
                out.append(key)
        return out

    def by_person(self, person):
        return self._find(lambda session: session.person == person)

    def by_email(self, email):
        wanted = email.lower()
        return self._find(lambda session: session.email == wanted)

    def by_idp_session(self, idp_session):
        return self._find(lambda session: session.idp_session == idp_session)


def tracked_from_person(local_id, person, expires_at=None) -> TrackedSession:
    return TrackedSession(
        local_id,
        getattr(person, "sub", None) if not isinstance(person, dict) else person.get("sub"),
        (getattr(person, "email", None) if not isinstance(person, dict) else person.get("email")) or None,
        (getattr(person, "sid", None) if not isinstance(person, dict) else person.get("sid")) or None,
        expires_at,
    )
