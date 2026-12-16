# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""The signed-in GNAP home: three tabs, a verification post, and the PEP table."""

import json
import sys
import threading
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import demo.app as demo  # noqa: E402


class _Quiet(demo.Demo):
    def log_message(self, fmt, *args):
        return


def _start():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Quiet)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def _get(port, path, cookie=None):
    conn = HTTPConnection("127.0.0.1", port, timeout=5)
    headers = {"cookie": cookie} if cookie else {}
    conn.request("GET", path, headers=headers)
    response = conn.getresponse()
    body = response.read().decode()
    status = response.status
    conn.close()
    return status, body


def test_signed_in_home_has_three_tabs():
    saved = (demo.GNAP, demo.GNAP_ERROR, demo.RECEIVER, demo.RECEIVER_STATE, list(demo.EVENTS), dict(demo.SESSION))
    demo.EVENTS.clear()
    demo.RECEIVER = None
    demo.RECEIVER_STATE = "not configured"
    person = SimpleNamespace(
        sub="urn:uuid:ada",
        iss="https://idp.example",
        email="ada@example.com",
        name="Ada",
        preferred_username="ada",
        acr="urn:example:mfa",
        claims={"username": "ada"},
        sid=None,
        uid=None,
    )
    demo.SESSION.clear()
    demo.SESSION["local"] = {"person": person, "grant": None}
    demo.GNAP = SimpleNamespace(pep=lambda: None, config=SimpleNamespace(finish_uri="http://127.0.0.1/callback"))
    demo.GNAP_ERROR = None
    cookie = f"{demo.SESSION_COOKIE}={demo.seal({'id': 'local'})}"
    server = _start()
    port = server.server_address[1]
    try:
        status, home = _get(port, "/", cookie)
        assert status == 200
        assert "<h1>Signed in as ada</h1>" in home
        assert 'role="tablist"' in home
        assert 'href="/?tab=identity"' in home and 'aria-selected="true"' in home
        assert 'href="/?tab=events"' in home
        assert 'href="/?tab=pep"' in home
        assert ">Identity</a>" in home
        assert "CAEP &amp; RISC events" in home
        assert ">Policy enforcement</a>" in home
        assert 'id="signal-count"' in home
        assert 'data-tab="identity"' in home
        assert ">Subject</th><td>urn:uuid:ada</td>" in home
        assert ">Issuer</th><td>https://idp.example</td>" in home
        assert ">Email</th><td>ada@example.com</td>" in home
        assert ">Username</th><td>ada</td>" in home
        assert ">acr</th><td>urn:example:mfa</td>" in home
        assert "NameID" not in home
        status, events = _get(port, "/?tab=events", cookie)
        assert status == 200 and 'data-tab="events"' in events
        assert "Request verification event" in events
        assert "No CAEP or RISC event yet." in events
        assert "verification event requested" not in events
        status, policy = _get(port, "/?tab=pep", cookie)
        assert "<h2>Policy enforcement</h2>" in policy
        assert "No policy enforcement point is configured." in policy

        class _Pep:
            def status(self):
                return {
                    "mode": "local",
                    "registered": True,
                    "holds_policy": True,
                    "policy_count": 2,
                    "events_received": 0,
                    "sync_token": "",
                    "last_error": "",
                    "decisions": 4,
                    "allowed": 3,
                    "refused": 1,
                }

        demo.GNAP = SimpleNamespace(pep=lambda: _Pep(), config=demo.GNAP.config)
        status, policy = _get(port, "/?tab=pep", cookie)
        assert "<th>Mode</th><td>local</td>" in policy
        assert "<th>Registered</th><td>yes</td>" in policy
        assert "<th>Decisions</th><td>4</td>" in policy
        assert "<th>Allowed</th><td>3</td>" in policy
        assert "<th>Denied</th><td>1</td>" in policy
        assert 'id="pep-decisions"' in policy and 'id="pep-control-plane"' in policy
        assert "No policy enforcement point is configured." not in policy
        counted = demo._policy_panel({"mode": "local", "decisions": 4, "allowed": 3, "refused": 1, "denied": 0})
        assert "<th>Decisions</th><td>4</td>" in counted
        assert "<th>Allowed</th><td>3</td>" in counted
        assert "<th>Denied</th><td>1</td>" in counted

        class _Receiver:
            def verify(self, state=None):
                self.state = state

        receiver = _Receiver()
        demo.RECEIVER = receiver
        conn = HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("POST", "/signals/verify", headers={"cookie": cookie})
        posted = conn.getresponse()
        posted.read()
        assert posted.status == 303
        assert posted.getheader("location") == "/?tab=events&verify=sent"
        assert isinstance(receiver.state, str) and receiver.state
        conn.request("GET", "/?tab=events&verify=sent", headers={"cookie": cookie})
        noticed = conn.getresponse().read().decode()
        assert "A verification event was requested; it appears below when the transmitter sends it." in noticed
        assert "verification event requested" not in noticed
        demo.EVENTS.append({"type": "https://schemas.openid.net/secevent/ssf/event-type/verification", "jti": "j1"})
        conn.request("GET", "/?tab=events", headers={"cookie": cookie})
        logged = conn.getresponse().read().decode()
        assert 'class="log-item"' in logged and "about the stream" in logged
        conn.close()
    finally:
        server.shutdown()
        server.server_close()
        demo.GNAP, demo.GNAP_ERROR, demo.RECEIVER, demo.RECEIVER_STATE, events, session = saved
        demo.EVENTS[:] = events
        demo.SESSION.clear()
        demo.SESSION.update(session)
