# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT

"""The embedded PEP: realm URL, subject id, a key of its own, and the receiver's stream."""

import json
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from gnap_caep_risc import GnapClient, GnapError, SignalsReceiver
from gnap_caep_risc.codec import b64url
from gnap_caep_risc.pep import (
    POLICIES_CHANGED_EVENT,
    decision_http_status,
    decision_kind,
    decision_why,
    default_pdp_url,
    is_permit,
    status_view,
    subject_for,
    subject_id,
    wants_events,
)
from gnap_caep_risc.ssf.session import TrackedSession
from gnap_caep_risc.subject import Person
from gnap_caep_risc.x509gen import create_self_signed_key_pair

SAME_KEY = "pep.assertionKey is the GNAP client instance key (privateKey); the PEP needs a key of its own"
READ_ONLY = (
    '<Policy xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" PolicyId="orders" Version="1.0" '
    'RuleCombiningAlgId="urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit"><Target/>'
    '<Rule RuleId="read" Effect="Permit"><Target><AnyOf><AllOf><Match MatchId="urn:oasis:names:tc:xacml:1.0:function:string-equal">'
    '<AttributeValue DataType="http://www.w3.org/2001/XMLSchema#string">read</AttributeValue>'
    '<AttributeDesignator Category="urn:oasis:names:tc:xacml:3.0:attribute-category:action" '
    'AttributeId="urn:oasis:names:tc:xacml:1.0:action:action-id" DataType="http://www.w3.org/2001/XMLSchema#string" '
    'MustBePresent="false"/></Match></AllOf></AnyOf></Target></Rule></Policy>'
)


def _person(sub, uid=None, preferred=None, claims=None):
    return Person(sub, dict(claims or {}), True, "https://idp.example", uid, None, None, preferred, None)


def test_the_pdp_url_is_the_grant_endpoints_realm():
    assert default_pdp_url("https://sts.example/realm/acme/gnap") == "https://sts.example/realm/acme"
    assert default_pdp_url("https://sts.example/realm/acme/as/gnap") == "https://sts.example/realm/acme"
    assert default_pdp_url("https://sts.example/gnap") == "https://sts.example"
    assert default_pdp_url("https://sts.example:8443/realm/acme/gnap/") == "https://sts.example:8443/realm/acme"
    assert default_pdp_url("http://127.0.0.1:9/realm/r/gnap") == "http://127.0.0.1:9/realm/r"
    assert default_pdp_url("not a url") == ""
    assert default_pdp_url("https://idp.example/realm/acme/gnap") != "https://idp.example"


def test_subject_id_prefers_account_then_username_then_preferred_then_sub():
    assert subject_id(_person("pairwise", "ada", "Ada", {"username": "from-token"})) == "ada"
    assert subject_id(_person("pairwise", None, "Ada", {"username": "from-token"})) == "from-token"
    assert subject_id(_person("pairwise", "", "Ada", {"username": ""})) == "Ada"
    assert subject_id(_person("pairwise", None, "Ada", {})) == "Ada"
    assert subject_id(_person("pairwise", None, "", {})) == "pairwise"
    assert subject_id(_person("", None, None, {})) == ""
    with_acr = _person("sub", "ada", None, {"acr": "urn:example:loa2", "username": "from-token"})
    assert subject_id(with_acr) == "ada"


def _require_package():
    import iya_pep  # A missing install fails this test. Do not skip it.
    return iya_pep


def _section(private_key, assertion_key, mode, extra=None):
    pep = {"name": "pep-test", "assertionKey": assertion_key, "pdpUrl": "https://sts.example"}
    if mode is not None:
        pep["mode"] = mode
    if extra:
        pep.update(extra)
    return {
        "grantEndpoint": "https://sts.example/realm/acme/gnap",
        "application": "app",
        "privateKey": private_key,
        "keyProof": "httpsig",
        "pep": pep,
    }


def test_the_assertion_key_must_not_be_the_client_key(tmp_path):
    _require_package()
    client = create_self_signed_key_pair("app")
    other = create_self_signed_key_pair("pep")
    same = tmp_path / "same.pem"
    different = tmp_path / "pep.pem"
    same.write_text(client.private_key_pem, encoding="utf-8")
    different.write_text(other.private_key_pem, encoding="utf-8")
    with pytest.raises(GnapError) as caught:
        GnapClient.resolve(_section(client.private_key_pem, str(same), "central"), str(tmp_path))
    assert caught.value.code == "config"
    assert str(caught.value) == SAME_KEY
    resolved = GnapClient.resolve(_section(client.private_key_pem, str(different), "central"), str(tmp_path))
    assert resolved.pep is not None
    assert wants_events(resolved.pep) is False
    cached = GnapClient.resolve(_section(client.private_key_pem, str(different), "central", {"permitCacheMs": 1000}), str(tmp_path))
    assert wants_events(cached.pep) is True
    local = GnapClient.resolve(_section(client.private_key_pem, str(different), None), str(tmp_path))
    assert wants_events(local.pep) is True
    view = status_view(local.pep)
    assert view["mode"] == "local"
    subject = subject_for(_person("sub", "ada", None, {"acr": "urn:example:loa2", "username": "from-token"}))
    assert subject is not None


def test_the_key_comparison_uses_the_package_thumbprint_helper(tmp_path, monkeypatch):
    iya_pep = _require_package()
    import gnap_caep_risc.pep as pep_module

    # The library keeps no thumbprint fallback of its own.
    assert not hasattr(pep_module, "jwk_thumbprint")
    client = create_self_signed_key_pair("app")
    other = create_self_signed_key_pair("pep")
    different = tmp_path / "pep.pem"
    different.write_text(other.private_key_pem, encoding="utf-8")

    def broken(jwk):
        raise RuntimeError("thumbprint helper failed")

    monkeypatch.setattr(iya_pep, "jwk_thumbprint", broken, raising=False)
    with pytest.raises(GnapError) as caught:
        GnapClient.resolve(_section(client.private_key_pem, str(different), "central"), str(tmp_path))
    assert caught.value.code == "config"
    assert "could not be computed" in str(caught.value)


@pytest.mark.parametrize("helper_answer", [None, ""])
def test_a_client_thumbprint_the_helper_cannot_compute_is_refused(tmp_path, monkeypatch, helper_answer):
    # Fails closed: before, a None thumbprint skipped the comparison.
    iya_pep = _require_package()
    client = create_self_signed_key_pair("app")
    same = tmp_path / "same.pem"
    same.write_text(client.private_key_pem, encoding="utf-8")
    monkeypatch.setattr(iya_pep, "jwk_thumbprint", lambda jwk: helper_answer, raising=False)
    with pytest.raises(GnapError) as caught:
        GnapClient.resolve(_section(client.private_key_pem, str(same), "central"), str(tmp_path))
    assert caught.value.code == "config"
    assert "client key's thumbprint could not be computed" in str(caught.value)


def test_a_pep_thumbprint_that_cannot_be_read_is_refused(tmp_path, monkeypatch):
    iya_pep = _require_package()
    client = create_self_signed_key_pair("app")
    other = create_self_signed_key_pair("pep")
    different = tmp_path / "pep.pem"
    different.write_text(other.private_key_pem, encoding="utf-8")
    monkeypatch.setattr(iya_pep.Pep, "key_thumbprint", lambda self: None)
    with pytest.raises(GnapError) as caught:
        GnapClient.resolve(_section(client.private_key_pem, str(different), "central"), str(tmp_path))
    assert caught.value.code == "config"
    assert "PEP key's thumbprint could not be computed" in str(caught.value)


def test_a_client_key_with_no_jwk_is_refused():
    from gnap_caep_risc.pep import _client_thumbprint

    iya_pep = _require_package()
    with pytest.raises(GnapError, match="no public JWK"):
        _client_thumbprint(iya_pep, None)


def test_a_pep_section_without_the_package_is_refused_at_load(tmp_path, monkeypatch):
    # The package is the optional pep extra: a pep section without it is
    # refused when the configuration is read, with how to install it.
    import sys

    client = create_self_signed_key_pair("app")
    monkeypatch.setitem(sys.modules, "iya_pep", None)
    with pytest.raises(GnapError) as caught:
        GnapClient.resolve(_section(client.private_key_pem, str(tmp_path / "pep.pem"), "central"), str(tmp_path))
    assert caught.value.code == "config"
    assert "iya-pep package is not installed" in str(caught.value)
    assert "gnap-caep-risc[pep]" in str(caught.value)


def _grant(person, expires_at, continuation=None):
    from gnap_caep_risc.client import Continuation, Grant
    grant = Grant("token", False, ["ssf.read"], expires_at=expires_at, subject=person, continuation=continuation)
    return grant


def test_decide_grant_denies_an_ended_grant_without_asking():
    _require_package()
    client_key = create_self_signed_key_pair("app")
    resolved = GnapClient.resolve({
        "grantEndpoint": "https://idp.example/gnap",
        "application": "app",
        "privateKey": client_key.private_key_pem,
        "keyProof": "httpsig",
    }, ".")
    client = GnapClient.create(resolved)
    from gnap_caep_risc.pep import make_access
    access = make_access("read", "order", "42")
    person = _person("sub", "ada", None, {"acr": "1"})
    open_grant = _grant(person, time.time() * 1000 + 120_000)
    none = client.decide_grant(open_grant, access)
    assert decision_http_status(none) == 403
    assert decision_why(none) == "no pep section is configured"
    assert decision_http_status(client.decide_grant(_grant(None, open_grant.expires_at), access)) == 403
    assert decision_why(client.decide_grant(_grant(None, open_grant.expires_at), access)) == "the grant names no subject"
    assert decision_why(client.decide_grant(_grant(person, 1), access)) == "the grant's access token has expired"
    from gnap_caep_risc.client import Continuation
    revoked = _grant(person, open_grant.expires_at, Continuation("https://idp.example/continue/1", "token"))
    client.remember_revoked(revoked.continuation.uri)
    assert decision_why(client.decide_grant(revoked, access)) == "the grant was revoked"
    assert decision_http_status(client.decide_grant(revoked, access)) == 403
    for index in range(10_000):
        client.remember_revoked(f"https://idp.example/continue/{index}")
    client.remember_revoked("https://idp.example/continue/last")
    oldest = _grant(person, open_grant.expires_at, Continuation("https://idp.example/continue/0", "token"))
    newest = _grant(person, open_grant.expires_at, Continuation("https://idp.example/continue/last", "token"))
    assert decision_why(client.decide_grant(oldest, access)) == "no pep section is configured"
    assert decision_why(client.decide_grant(newest, access)) == "the grant was revoked"


def _respond(handler, status, body, content_type="application/json"):
    raw = body if isinstance(body, bytes) else body.encode("utf-8")
    handler.send_response(status)
    handler.send_header("content-type", content_type)
    handler.send_header("content-length", str(len(raw)))
    handler.end_headers()
    if raw:
        handler.wfile.write(raw)


def test_local_mode_fails_closed_then_decides_in_process():
    _require_package()
    policies_up = {"on": False}
    evaluations = {"n": 0}
    policy_pulls = {"n": 0}
    catalogue = json.dumps({
        "syncToken": "c1",
        "rows": [{"object": "subject", "property": "acr", "attributeId": "urn:example:acr"}],
        "settings": {"obligationsProfile": False},
    })
    policies = json.dumps({
        "syncToken": "p1",
        "policies": [{
            "policyId": "orders", "kind": "Policy", "version": "1.0", "isRoot": True, "document": READ_ONLY,
        }],
    })

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            return

        def _body(self):
            length = int(self.headers.get("content-length") or 0)
            return self.rfile.read(length) if length else b""

        def _handle(self):
            self._body()
            path = self.path.split("?", 1)[0]
            method = self.command
            authorization = self.headers.get("authorization") or ""
            if method == "POST" and path == "/oauth2/token":
                _respond(self, 200, '{"access_token":"pep-token","token_type":"DPoP","expires_in":300}')
                return
            if not authorization.startswith("DPoP "):
                _respond(self, 401, '{"error":"invalid_token"}')
                return
            if method == "POST" and path == "/xacml/pep/register":
                _respond(self, 201, '{"registered":true}')
                return
            if method == "POST" and path == "/xacml/pep/heartbeat":
                _respond(self, 200, '{"acknowledged":true,"current":true}')
                return
            if method == "GET" and path == "/xacml/pep/authzen-catalogue":
                _respond(self, 200, catalogue)
                return
            if path == "/xacml/pep/policies":
                policy_pulls["n"] += 1
                if method != "GET" or not policies_up["on"]:
                    _respond(self, 503, '{"error":"server_error","error_description":"not now"}')
                    return
                _respond(self, 200, policies)
                return
            if method == "POST" and path == "/admin-api/pep-audit":
                _respond(self, 200, '{"acknowledged":0}')
                return
            if method == "POST" and path == "/access/v1/evaluation":
                evaluations["n"] += 1
                _respond(self, 200, '{"decision":true}')
                return
            _respond(self, 404, '{"error":"not_found"}')

        def do_GET(self):
            self._handle()

        def do_POST(self):
            self._handle()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    client = None
    try:
        base = f"http://127.0.0.1:{server.server_address[1]}"
        client_key = create_self_signed_key_pair("app")
        pep_key = create_self_signed_key_pair("pep")
        import tempfile
        from pathlib import Path
        directory = Path(tempfile.mkdtemp(prefix="gnap-pep-"))
        key = directory / "pep-key.pem"
        key.write_text(pep_key.private_key_pem, encoding="utf-8")
        client = GnapClient.create(GnapClient.resolve({
            "grantEndpoint": "https://idp.example/gnap",
            "application": "app",
            "privateKey": client_key.private_key_pem,
            "keyProof": "httpsig",
            "pep": {
                "name": "pep-test", "mode": "local", "assertionKey": str(key),
                "pdpUrl": base, "pollIntervalMs": 1000, "signals": False,
            },
        }, str(directory)))
        from gnap_caep_risc.pep import make_access
        who = _person("0b6e-pairwise", "alice", "alice.token", {"acr": "urn:example:mfa", "amr": ["pwd", "otp"], "auth_time": 1_700_000_000})
        closed = client.decide(who, make_access("read", "order", "42"))
        assert decision_kind(closed).lower() == "unavailable"
        assert decision_http_status(closed) == 403
        policies_up["on"] = True
        deadline = time.time() + 12
        held = False
        while time.time() < deadline:
            if status_view(client.pep()).get("holdsPolicy"):
                held = True
                break
            time.sleep(0.1)
        assert held, "the poll did not pull a policy: " + str(status_view(client.pep()).get("lastError"))
        assert is_permit(client.decide(who, make_access("read", "order", "42")))
        assert decision_http_status(client.decide(who, make_access("read", "order", "42"))) == 200
        denied = client.decide(who, make_access("write", "order", "42"))
        assert decision_kind(denied).lower() == "deny"
        assert decision_http_status(denied) == 403
        assert evaluations["n"] == 0
        assert policy_pulls["n"] >= 2
    finally:
        if client is not None and client.pep() is not None:
            try:
                client.pep().stop()
            except Exception:
                pass
        server.shutdown()


# --- receiver: policy event, the application subject, stream state, a reused stream ---

_PRIVATE = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _unsigned(number):
    return number.to_bytes(max(1, (number.bit_length() + 7) // 8), "big")


def _jwk():
    numbers = _PRIVATE.public_key().public_numbers()
    return {"kty": "RSA", "n": b64url(_unsigned(numbers.n)), "e": b64url(_unsigned(numbers.e)), "kid": "k1", "alg": "RS256"}


def _jws(payload):
    header = {"alg": "RS256", "kid": "k1", "typ": "secevent+jwt"}
    h = b64url(json.dumps(header, separators=(",", ":")).encode())
    p = b64url(json.dumps(payload, separators=(",", ":")).encode())
    sig = _PRIVATE.sign(f"{h}.{p}".encode(), padding.PKCS1v15(), hashes.SHA256())
    return f"{h}.{p}.{b64url(sig)}"


class _FakePep:
    def __init__(self, application="demo-app", mode="local", permit_cache_ms=0):
        self.application = application
        self.mode = mode
        self.permit_cache_ms = permit_cache_ms
        self.streams = []
        self.events = []

    def config(self):
        return self

    def set_event_stream(self, state):
        self.streams.append(state)

    def on_policy_event(self, payload):
        self.events.append(payload)
        return True


def _stream_name(value):
    text = getattr(value, "name", None) or getattr(value, "value", None) or value
    return str(text).split(".")[-1].lower()


class _Tx:
    def __init__(self):
        self.queue = {}
        self.streams = []
        self.created = 0
        self.adds = []
        self.removes = []
        self.patches = []
        self.polls = {"fail": 0}
        self.base = ""


def _start_tx():
    state = _Tx()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            return

        def _read(self):
            length = int(self.headers.get("content-length") or 0)
            return self.rfile.read(length).decode() if length else ""

        def _out(self, status, body=None):
            if status == 204:
                self.send_response(204)
                self.send_header("content-length", "0")
                self.end_headers()
                return
            raw = b"" if body is None else json.dumps(body).encode()
            self.send_response(status)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(raw)))
            self.end_headers()
            if raw:
                self.wfile.write(raw)

        def _handle(self):
            text = self._read()
            path = self.path.split("?", 1)[0]
            if path == "/.well-known/ssf-configuration":
                self._out(200, {
                    "issuer": state.base, "jwks_uri": f"{state.base}/jwks",
                    "configuration_endpoint": f"{state.base}/ssf/stream",
                    "verification_endpoint": f"{state.base}/ssf/verify",
                    "add_subject_endpoint": f"{state.base}/ssf/add",
                    "remove_subject_endpoint": f"{state.base}/ssf/remove",
                    "delivery_methods_supported": ["urn:ietf:rfc:8936"],
                })
                return
            if path == "/jwks":
                self._out(200, {"keys": [_jwk()]})
                return
            if path == "/ssf/stream" and self.command == "GET":
                self._out(200, state.streams)
                return
            if path == "/ssf/stream" and self.command == "POST":
                body = json.loads(text)
                state.created += 1
                stream = {
                    "stream_id": f"s{state.created}", "iss": state.base, "aud": "my-app",
                    "delivery": {"method": body["delivery"]["method"], "endpoint_url": f"{state.base}/ssf/poll/s{state.created}"},
                    "events_requested": body["events_requested"], "events_delivered": body["events_requested"],
                }
                state.streams.append(stream)
                self._out(201, stream)
                return
            if path == "/ssf/stream" and self.command == "PATCH":
                body = json.loads(text or "{}")
                state.patches.append(body)
                updated = None
                for stream in state.streams:
                    if stream.get("stream_id") == body.get("stream_id"):
                        stream["events_requested"] = body.get("events_requested")
                        stream["events_delivered"] = body.get("events_requested")
                        updated = stream
                self._out(200, updated or {})
                return
            if path == "/ssf/add" and self.command == "POST":
                state.adds.append(json.loads(text))
                self._out(204)
                return
            if path == "/ssf/remove" and self.command == "POST":
                state.removes.append(json.loads(text))
                self._out(204)
                return
            if path.startswith("/ssf/poll/"):
                if state.polls["fail"]:
                    state.polls["fail"] -= 1
                    self._out(500, {"error": "down"})
                    return
                body = json.loads(text or "{}")
                for jti in body.get("ack") or []:
                    state.queue.pop(jti, None)
                self._out(200, {"sets": dict(state.queue), "moreAvailable": False})
                return
            self._out(404, {"error": "not_found"})

        def do_GET(self):
            self._handle()

        def do_POST(self):
            self._handle()

        def do_PATCH(self):
            self._handle()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    state.base = f"http://127.0.0.1:{server.server_address[1]}"
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, state


def _receiver(state, pep, sessions=None):
    def ended(ids, event):
        return None

    receiver = SignalsReceiver(state.base, ended, poll_interval_ms=60_000, description="pep test")
    receiver.use_pep(pep)
    for session in sessions or []:
        receiver.track(session)
    return receiver


def test_the_receiver_asks_for_the_policy_event_and_names_the_application():
    server, state = _start_tx()
    pep = _FakePep("demo-app")
    person = TrackedSession("local-1", "urn:uuid:ada", "ada@example.com", "sid-1")
    receiver = _receiver(state, pep, [person])
    try:
        receiver.start()
        created = state.streams[-1]
        assert POLICIES_CHANGED_EVENT in created["events_requested"]
        assert state.adds, "the application was not added"
        first = state.adds[0]["subject"]
        assert first == {"format": "opaque", "id": "demo-app"}
        assert state.adds[0]["verified"] is True
        people = [item["subject"] for item in state.adds[1:]]
        assert {"format": "iss_sub", "iss": state.base, "sub": "urn:uuid:ada"} in people
        assert _stream_name(pep.streams[0]) == "requested"
        jti = str(uuid.uuid4())
        state.queue[jti] = _jws({
            "iss": state.base, "aud": "my-app", "jti": jti, "iat": 1,
            "events": {POLICIES_CHANGED_EVENT: {"sync": "p2"}},
        })
        receiver.poll_once()
        assert pep.events == [{"sync": "p2"}]
        receiver.untrack("local-1")
        assert any(item["subject"].get("format") == "iss_sub" for item in state.removes)
        assert all(item["subject"].get("format") != "opaque" for item in state.removes)
    finally:
        receiver.stop()
        server.shutdown()


def test_a_reused_stream_gets_the_policy_event_added():
    server, state = _start_tx()
    state.streams.append({
        "stream_id": "old", "iss": "later", "aud": "my-app",
        "delivery": {"method": "urn:ietf:rfc:8936", "endpoint_url": "http://127.0.0.1/ssf/poll/old"},
        "events_requested": ["https://schemas.openid.net/secevent/caep/event-type/session-revoked"],
        "events_delivered": ["https://schemas.openid.net/secevent/caep/event-type/session-revoked"],
    })
    pep = _FakePep()
    receiver = _receiver(state, pep)
    try:
        # The poll URL above is not this stub; point it at the stub once the base is known.
        state.streams[0]["delivery"]["endpoint_url"] = state.base + "/ssf/poll/old"
        state.streams[0]["iss"] = state.base
        receiver.start()
        assert state.patches, "the reused stream was not updated"
        assert POLICIES_CHANGED_EVENT in state.patches[0]["events_requested"]
        assert state.created == 0
    finally:
        receiver.stop()
        server.shutdown()


def test_the_peps_stream_state_follows_the_polls():
    server, state = _start_tx()
    state.polls["fail"] = 1
    pep = _FakePep()
    receiver = _receiver(state, pep)
    try:
        receiver.start()
        names = [_stream_name(item) for item in pep.streams]
        assert "requested" in names
        assert names[-1] == "down"
        receiver.poll_once()
        assert _stream_name(pep.streams[-1]) == "requested"
        receiver.stop()
        assert _stream_name(pep.streams[-1]) == "down"
    finally:
        server.shutdown()


def test_central_without_a_cache_does_not_ask_for_the_policy_event():
    server, state = _start_tx()
    pep = _FakePep(mode="central", permit_cache_ms=0)
    receiver = _receiver(state, pep)
    try:
        receiver.start()
        assert POLICIES_CHANGED_EVENT not in state.streams[-1]["events_requested"]
        assert state.adds == []
        assert pep.streams == []
    finally:
        receiver.stop()
        server.shutdown()
