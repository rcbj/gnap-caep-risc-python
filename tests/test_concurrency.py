# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT

"""The concurrency suite: one GnapClient, one SignalsReceiver and the demo
application shared by many request threads.

Threads start together on a barrier, the interpreter switches threads as
often as it can (sys.setswitchinterval), and each race runs for many rounds.
"""

import json
import sys
import threading
import time
import uuid
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import quote

import pytest

from gnap_caep_risc import EVENT, GnapError, MemorySessionIndex, SignalsReceiver, TrackedSession
from test_client import _client, finish_hash, start_server
from test_ssf import JWK, deliver, session, start_transmitter

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def _switch_often():
    before = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)
    yield
    sys.setswitchinterval(before)


@pytest.fixture(scope="module")
def grant_server():
    server, state = start_server("")
    yield state
    server.shutdown()


def _race(fn, threads=16):
    barrier = threading.Barrier(threads)
    out = [None] * threads
    errors = []

    def run(index):
        barrier.wait()
        try:
            out[index] = fn(index)
        except Exception as error:  # noqa: BLE001 - a test collects every failure
            errors.append(error)

    workers = [threading.Thread(target=run, args=(i,)) for i in range(threads)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(30)
    assert not any(worker.is_alive() for worker in workers), "a raced thread did not finish"
    return out, errors


class _Quiet:
    def info(self, *args):
        return

    def warn(self, *args):
        return

    def error(self, *args):
        return


# -- one-time values: the interaction finish ------------------------------------------


def test_concurrency_a_finish_is_matched_once_while_other_grants_start(grant_server):
    gnap = _client(grant_server, "httpsig")
    gnap.discover()
    answer = {"interact": {"redirect": f"{grant_server.base}/interact/1", "finish": "server-nonce"},
              "continue": {"uri": f"{grant_server.base}/continue", "wait": 0, "access_token": {"value": "c"}}}
    for round_number in range(40):
        for number in range(200):
            made = gnap._remember_pending(answer, f"r{round_number}-{number}", None, None)
        target = made.id  # the grant whose client nonce is r<round>-199
        digest = finish_hash(f"r{round_number}-199", "ref", f"{grant_server.base}/gnap")
        stop = threading.Event()

        def add():
            number = 0
            while not stop.is_set():
                gnap._remember_pending(answer, f"x{round_number}-{number}", None, None)
                number += 1

        adder = threading.Thread(target=add)
        adder.start()
        try:
            out, errors = _race(lambda index: gnap._match(digest, "ref").id, 8)
        finally:
            stop.set()
            adder.join(5)
        assert [one for one in out if one is not None] == [target], "a finish was claimed more than once, or not at all"
        assert len(errors) == 7
        assert all(isinstance(error, GnapError) and "already used" in str(error) for error in errors), errors
        with gnap._lock:
            gnap._pending.clear()
            gnap._nonces.clear()


def test_concurrency_one_finish_presented_by_many_threads_continues_once(grant_server):
    gnap = _client(grant_server, "httpsig")
    for _round in range(5):
        started = gnap.request_grant()
        digest = finish_hash(gnap._nonces[started.pending.id][0], "ref-x", f"{grant_server.base}/gnap")
        out, errors = _race(lambda index: gnap.finish_redirect({"hash": digest, "interact_ref": "ref-x"}, [started.pending.id]), 8)
        assert sum(1 for done in out if done is not None) == 1
        assert len(errors) == 7 and all(isinstance(error, GnapError) for error in errors)


def test_concurrency_several_people_sign_in_at_once_and_get_their_own_grants(grant_server):
    gnap = _client(grant_server, "httpsig")
    people = [f"person-{index}" for index in range(8)]

    def sign_in(index):
        started = gnap.request_grant()
        digest = finish_hash(gnap._nonces[started.pending.id][0], f"as:{people[index]}", f"{grant_server.base}/gnap")
        return gnap.finish_redirect({"hash": digest, "interact_ref": f"as:{people[index]}"}, [started.pending.id])

    out, errors = _race(sign_in, len(people))
    assert errors == []
    for index, done in enumerate(out):
        assert done.grant.subject.sub == people[index], "a grant carries another person's subject"
        assert done.grant.subject.email == f"{people[index]}@example.com"
    with gnap._lock:
        assert gnap._pending == {}


def test_concurrency_the_id_token_keys_are_fetched_once(grant_server):
    gnap = _client(grant_server, "httpsig")
    before = len([call for call in grant_server.seen if call["url"] == "/jwks"])
    out, errors = _race(lambda index: gnap._id_token_keys())
    assert errors == []
    assert all(keys is out[0] for keys in out)
    assert len([call for call in grant_server.seen if call["url"] == "/jwks"]) - before == 1


# -- the session index -------------------------------------------------------------------


def test_concurrency_the_session_index_survives_lookups_over_expired_sessions():
    for _round in range(50):
        index = MemorySessionIndex()
        now = time.time() * 1000
        for number in range(300):
            index.add(TrackedSession(f"s{number}", f"p{number % 30}", None, None, (now - 1000) if number < 200 else None))

        def look(thread):
            if thread % 4 == 0:
                index.add(TrackedSession(f"new-{thread}", "p1"))
                return None
            if thread % 4 == 1:
                return index.snapshot()
            return index.by_person("p1")

        _out, errors = _race(look, 12)
        assert errors == [], errors
        assert {f"new-{thread}" for thread in range(0, 12, 4)} <= set(index.by_person("p1"))


def test_concurrency_the_session_index_loses_no_entries_under_concurrent_adds_and_removes():
    index = MemorySessionIndex()

    def churn(thread):
        for number in range(200):
            index.add(TrackedSession(f"t{thread}-{number}", f"p{thread}", f"P{thread}@x.example"))
            if number % 2:
                index.remove(f"t{thread}-{number}")

    _out, errors = _race(churn, 8)
    assert errors == []
    for thread in range(8):
        assert len(index.by_person(f"p{thread}")) == 100
        assert len(index.by_email(f"p{thread}@x.example")) == 100


# -- Shared Signals --------------------------------------------------------------------------


def test_concurrency_a_session_revoked_for_one_person_ends_only_their_sessions():
    server, stub = start_transmitter()
    try:
        ended = []
        receiver = SignalsReceiver(stub.base, lambda ids, event: ended.extend(ids),
                                   headers=lambda request: {"authorization": "GNAP app-token"},
                                   poll_interval_ms=60_000, log=_Quiet())
        receiver.start()
        receiver.stop()

        def sign_in(thread):
            person = "alice" if thread % 2 == 0 else "bob"
            receiver.track(session(f"L-{person}-{thread}", person, f"IDP-{person}-{thread}"))

        _out, errors = _race(sign_in, 8)
        assert errors == []
        deliver(stub, EVENT.session_revoked, {"format": "iss_sub", "iss": stub.base, "sub": "urn:uuid:alice"})
        receiver.poll_once()
        assert sorted(ended) == sorted(f"L-alice-{thread}" for thread in range(0, 8, 2))
        left = sorted(one.local_id for one in receiver._index.snapshot())
        assert left == sorted(f"L-bob-{thread}" for thread in range(1, 8, 2))
    finally:
        server.shutdown()


def _subject_transmitter():
    calls = []
    lock = threading.Lock()
    state = SimpleNamespace(base="")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def _out(self, status, body=None):
            raw = b"" if body is None else json.dumps(body).encode()
            self.send_response(status)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):
            self._handle()

        def do_POST(self):
            self._handle()

        def _handle(self):
            length = int(self.headers.get("content-length") or 0)
            text = self.rfile.read(length).decode() if length else ""
            path = self.path.split("?", 1)[0]
            base = state.base
            if path == "/.well-known/ssf-configuration":
                return self._out(200, {
                    "issuer": base, "jwks_uri": f"{base}/jwks", "configuration_endpoint": f"{base}/ssf/stream",
                    "add_subject_endpoint": f"{base}/ssf/subjects:add",
                    "remove_subject_endpoint": f"{base}/ssf/subjects:remove",
                    "delivery_methods_supported": ["urn:ietf:rfc:8936"],
                })
            if path == "/jwks":
                return self._out(200, {"keys": [JWK]})
            if path == "/ssf/stream" and self.command == "GET":
                return self._out(200, [])
            if path == "/ssf/stream" and self.command == "POST":
                body = json.loads(text)
                return self._out(201, {
                    "stream_id": "s1", "iss": base, "aud": "my-app",
                    "delivery": {"method": body["delivery"]["method"], "endpoint_url": f"{base}/ssf/poll/s1"},
                    "events_requested": body["events_requested"], "events_delivered": body["events_requested"],
                })
            if path.startswith("/ssf/subjects:"):
                body = json.loads(text)
                with lock:
                    calls.append((path.rsplit(":", 1)[1], body["subject"].get("sub")))
                return self._out(204)
            if path.startswith("/ssf/poll/"):
                return self._out(200, {"sets": {}, "moreAvailable": False})
            return self._out(404, {"error": "not_found"})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    state.base = f"http://127.0.0.1:{server.server_address[1]}"
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, state.base, calls, lock


class _SlowLookups(MemorySessionIndex):
    """Lookups pause after they have looked, widening the window between
    deciding no one else is signed in and acting on it."""

    def snapshot(self):
        found = super().snapshot()
        time.sleep(0.002)
        return found

    def by_person(self, person):
        found = super().by_person(person)
        time.sleep(0.002)
        return found

    def by_email(self, email):
        found = super().by_email(email)
        time.sleep(0.002)
        return found


class _NoSlotsStore:
    """An application store that cannot list its slots, so snapshot() sees nothing."""

    def __init__(self):
        self.rows = {}
        self.lock = threading.Lock()

    def get(self, slot):
        with self.lock:
            return self.rows.get(slot)

    def set(self, slot, record):
        with self.lock:
            self.rows[slot] = dict(record)

    def delete(self, slot):
        with self.lock:
            self.rows.pop(slot, None)


def test_untracking_asks_the_index_about_the_person_and_not_for_every_session():
    from gnap_caep_risc.token_cache import StaticCacheKeyProvider

    server, base, calls, lock = _subject_transmitter()
    try:
        index = MemorySessionIndex(store=_NoSlotsStore(),
                                   cache_key_provider=StaticCacheKeyProvider({"k": bytes(32)}, "k", bytes(range(32))))
        receiver = SignalsReceiver(base, lambda ids, event: None, headers=lambda request: {},
                                   session_index=index, poll_interval_ms=60_000, log=_Quiet())
        receiver.start()
        receiver.stop()
        index.snapshot = lambda: (_ for _ in ()).throw(AssertionError("snapshot() decrypts every session"))
        receiver.track(session("L-1", "alice", "IDP-1"))
        receiver.track(session("L-2", "alice", "IDP-2"))
        receiver.untrack("L-1")
        with lock:
            assert [kind for kind, sub in calls if sub == "urn:uuid:alice"][-1] == "add", "alice still has L-2"
        receiver.untrack("L-2")
        with lock:
            assert [kind for kind, sub in calls if sub == "urn:uuid:alice"][-1] == "remove"
    finally:
        server.shutdown()


def test_concurrency_tracking_and_untracking_one_person_keeps_the_subscription_right():
    server, base, calls, lock = _subject_transmitter()
    try:
        receiver = SignalsReceiver(base, lambda ids, event: None, headers=lambda request: {},
                                   session_index=_SlowLookups(), poll_interval_ms=60_000, log=_Quiet())
        receiver.start()
        receiver.stop()
        for round_number in range(20):
            receiver.track(session(f"L-old-{round_number}", "alice", "IDP-old"))

            def one(thread):
                if thread == 0:
                    receiver.untrack(f"L-old-{round_number}")
                else:
                    time.sleep(0.0005)
                    receiver.track(session(f"L-new-{round_number}", "alice", "IDP-new"))

            _out, errors = _race(one, 2)
            assert errors == []
            with lock:
                last = [kind for kind, sub in calls if sub == "urn:uuid:alice"][-1]
            assert last == "add", "alice is signed in and the last subject call removed her"
            receiver.untrack(f"L-new-{round_number}")
            with lock:
                assert [kind for kind, sub in calls if sub == "urn:uuid:alice"][-1] == "remove"
    finally:
        server.shutdown()


def test_concurrency_poll_once_racing_stop_leaves_no_timer():
    server, stub = start_transmitter()
    try:
        for _round in range(10):
            receiver = SignalsReceiver(stub.base, lambda ids, event: None,
                                       headers=lambda request: {"authorization": "GNAP app-token"},
                                       poll_interval_ms=10, log=_Quiet())
            receiver.start()

            def one(thread):
                if thread == 0:
                    receiver.stop()
                    return None
                return receiver.poll_once()

            _out, errors = _race(one, 6)
            assert errors == []
            time.sleep(0.05)
            assert receiver._timer is None or not receiver._timer.is_alive()
    finally:
        server.shutdown()


# -- the demo -----------------------------------------------------------------------------------


@pytest.fixture()
def demo(grant_server, monkeypatch):
    sys.path.insert(0, str(ROOT))
    import demo.app as app

    # demo/gnap.json names a transmitter; these tests run no receiver.
    monkeypatch.setattr(app, "_signals_wanted", lambda: None)

    saved = (app.GNAP, app.RECEIVER, app._APP_GRANT, app.INDEX)
    app.GNAP = _client(grant_server, "httpsig")
    app.RECEIVER = None
    app._APP_GRANT = None
    app.INDEX = MemorySessionIndex()
    app.SESSION.clear()
    yield app
    app.GNAP, app.RECEIVER, app._APP_GRANT, app.INDEX = saved
    app.SESSION.clear()


def test_concurrency_the_demo_ends_only_the_revoked_persons_sessions_on_an_unmatched_event(demo):
    for local, person in (("A1", "alice"), ("A2", "alice"), ("B1", "bob")):
        demo.SESSION[local] = {"person": SimpleNamespace(sub=f"urn:uuid:{person}"), "grant": None}
        demo.INDEX.add(TrackedSession(local, f"urn:uuid:{person}", f"{person}@example.com", None))
    event = SimpleNamespace(type=EVENT.session_revoked, subject={"person": "urn:uuid:alice", "idp_session": "SSO-1"},
                            sessions=[], jti=str(uuid.uuid4()))
    demo._remember_event(event)
    assert sorted(demo.SESSION) == ["B1"], "a session-revoked about alice ended someone else's session"
    demo._remember_event(SimpleNamespace(type=EVENT.session_revoked, subject={}, sessions=[], jti="x"))
    assert sorted(demo.SESSION) == ["B1"], "an event about nobody ended a session"


def test_concurrency_the_demo_polls_with_one_application_grant_never_a_persons(demo, grant_server):
    asked = []

    class Fake:
        def request_grant(self, **options):
            asked.append(options)
            time.sleep(0.01)
            return SimpleNamespace(grant=SimpleNamespace(expires_at=time.time() * 1000 + 3_600_000), pending=None)

    demo.GNAP = Fake()
    out, errors = _race(lambda index: demo.application_grant())
    assert errors == []
    assert all(grant is out[0] for grant in out)
    assert asked == [{"subject": False, "interact": False}], "the stream's grant was not one client-only request"
    assert not hasattr(demo, "LATEST")


def _cookie_of(response, name):
    for raw in response.headers.get_all("set-cookie") or []:
        pair = raw.split(";", 1)[0]
        if pair.startswith(name + "="):
            return pair[len(name) + 1:]
    return None


def test_concurrency_several_people_use_the_demo_at_once_and_see_only_their_own_session(demo, grant_server):
    class Quiet(demo.Demo):
        def log_message(self, fmt, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Quiet)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]
    names = [f"person-{index}" for index in range(8)]

    def sign_in(index):
        conn = HTTPConnection("127.0.0.1", port, timeout=20)
        conn.request("GET", "/login")
        started = conn.getresponse()
        started.read()
        assert started.status == 302
        pending = _cookie_of(started, demo.PENDING_COOKIE)
        pending_id = demo.unseal(pending)["ids"][0]
        with demo.client()._lock:
            nonce = demo.client()._nonces[pending_id][0]  # what the grant server was sent
        ref = f"as:{names[index]}"
        digest = finish_hash(nonce, ref, f"{grant_server.base}/gnap")
        conn.request("GET", f"/callback?hash={quote(digest)}&interact_ref={quote(ref)}", headers={"cookie": f"{demo.PENDING_COOKIE}={pending}"})
        done = conn.getresponse()
        done.read()
        assert done.status == 303, done.status
        conn.close()
        return _cookie_of(done, demo.SESSION_COOKIE)

    def home(sid):
        conn = HTTPConnection("127.0.0.1", port, timeout=20)
        conn.request("GET", "/live-status", headers={"cookie": f"{demo.SESSION_COOKIE}={sid}"} if sid else {})
        body = json.loads(conn.getresponse().read())
        conn.close()
        return body

    try:
        cookies, errors = _race(sign_in, len(names))
        assert errors == []
        statuses, errors = _race(lambda index: home(cookies[index]), len(names))
        assert errors == []
        for index, status in enumerate(statuses):
            assert status["signedIn"] is True
            assert status["subject"] == f"{names[index]}@example.com", "the live status showed another person's sign-in"
        assert home(None)["signedIn"] is False
        conn = HTTPConnection("127.0.0.1", port, timeout=20)
        conn.request("POST", "/logout", headers={"cookie": f"{demo.SESSION_COOKIE}={cookies[0]}"})
        conn.getresponse().read()
        conn.close()
        assert home(cookies[0])["signedIn"] is False
        for index in range(1, len(names)):
            assert home(cookies[index])["subject"] == f"{names[index]}@example.com"
    finally:
        server.shutdown()
        server.server_close()


def test_the_demo_cookie_names_are_this_repositorys_own(demo):
    # Browsers do not separate cookies by port: a generic name (sid, gsid)
    # would let another demo on the same host overwrite this one's sign-in.
    assert demo.SESSION_COOKIE == "gnap_caep_risc_python_sid"
    assert demo.PENDING_COOKIE == "gnap_caep_risc_python_pending"


def test_concurrency_the_session_cookie_is_secure_on_https(demo):
    demo.GNAP.config.finish_uri = "https://app.example/callback"
    assert demo._secure() == "; Secure"
    demo.GNAP.config.finish_uri = "http://127.0.0.1:3000/callback"
    assert demo._secure() == ""


def test_the_demo_drops_its_own_grant_on_a_401_and_requests_a_new_one(demo, monkeypatch):
    issued = []

    def request_grant(subject=True, interact=True):
        assert subject is False and interact is False
        issued.append(SimpleNamespace(access_token=f"app-{len(issued) + 1}", expires_at=None))
        return SimpleNamespace(grant=issued[-1])

    monkeypatch.setattr(demo.GNAP, "request_grant", request_grant)
    first = demo.application_grant()
    assert demo.application_grant() is first
    # A 401 for a token that is no longer the cached one leaves the grant alone.
    assert demo.drop_application_grant({"status": 401, "authorization": "GNAP app-0"}) is False
    assert demo.application_grant() is first
    assert demo.drop_application_grant({"status": 401, "authorization": "GNAP app-1"}) is True
    second = demo.application_grant()
    assert second is not first and second.access_token == "app-2"
    assert len(issued) == 2
