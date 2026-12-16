# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT

"""A small GNAP sign-in demo. The private key stays in this process. Tokens stay off the browser.

GET  /healthz      200 and the body ok. This does not read the client key.
GET  /live-status  JSON: signedIn, subject, receiver, and accepted events. No tokens.
GET  /             a page with a sign-in control, or the signed-in page (three tabs)
GET  /login        starts a grant and redirects the browser
GET  /callback     finishes the redirect
POST /logout       signs this browser out of this application
POST /signals/verify  asks the receiver for a verification event
POST /gnap/push    a push finish

PORT is the bind port (default 3000). A loopback finish URI and display URI follow that port.
PUBLIC_URL or --public-url replaces the origin and keeps the path. pollIntervalMs is the Shared
Signals poll interval in milliseconds.
"""

import hashlib
import hmac
import json
import os
import secrets
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "scripts"))

from gnap_caep_risc import EVENT, GnapClient, GnapError, MemorySessionIndex, SignalsReceiver, tracked_from_person  # noqa: E402
from gnap_caep_risc.pep import decision_http_status, decision_why, make_access, status_view  # noqa: E402
from redirects import redirects_for  # noqa: E402

CONFIG = Path(os.environ.get("GNAP_CONFIG") or (HERE / "gnap.json"))
SECRET = os.environ.get("SESSION_SECRET", "").encode() or secrets.token_bytes(32)
PUBLIC = HERE / "public"


def _args(argv):
    public = os.environ.get("PUBLIC_URL") or ""
    given = bool(public)
    index = 0
    while index < len(argv):
        if argv[index] == "--public-url":
            index += 1
            public = argv[index] if index < len(argv) else ""
            given = True
        index += 1
    return public.rstrip("/"), given


PUBLIC_URL, PUBLIC_GIVEN = _args(sys.argv[1:])
PORT = int(os.environ.get("PORT") or 3000)

# The cookie names carry this repository's name: browsers do not separate
# cookies by port, so two demos on one host under a shared name (sid, gsid)
# would overwrite each other's sign-in.
SESSION_COOKIE = "gnap_caep_risc_python_sid"
PENDING_COOKIE = "gnap_caep_risc_python_pending"

GNAP = None
GNAP_ERROR = None
# Each browser's sign-in, keyed by its own SESSION_COOKIE cookie. Never a process-wide
# "current" or "latest" user.
SESSION = {}
RECEIVER = None
RECEIVER_STATE = ""
EVENTS = []
# The receiver's session index, kept so the demo can match an ending event
# by its subject.
INDEX = MemorySessionIndex()
# The client, the receiver and the application's own grant are each built
# once; a lock and a second look keep two requests from building two.
_GNAP_LOCK = threading.Lock()
_RECEIVER_LOCK = threading.Lock()
_APP_GRANT_LOCK = threading.Lock()
_APP_GRANT = None
# A grant this close to its expiry is replaced before the stream is polled.
_APP_GRANT_MARGIN_MS = 30_000


def _b64(data: bytes) -> str:
    import base64
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64(value: str) -> bytes:
    import base64
    pad = "=" * ((4 - len(value) % 4) % 4)
    return base64.urlsafe_b64decode(value + pad)


def seal(payload) -> str:
    raw = _b64(json.dumps(payload, separators=(",", ":")).encode())
    mac = hmac.new(SECRET, raw.encode(), hashlib.sha256).hexdigest()
    return f"{raw}.{mac}"


def unseal(token):
    if not token or "." not in token:
        return None
    raw, mac = token.rsplit(".", 1)
    expected = hmac.new(SECRET, raw.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, mac):
        return None
    try:
        return json.loads(_unb64(raw))
    except Exception:
        return None


def _cookie(header, name):
    for part in (header or "").split(";"):
        item = part.strip()
        if item.startswith(name + "="):
            return item[len(name) + 1:]
    return ""


def read_raw():
    raw = json.loads(CONFIG.read_text(encoding="utf-8"))
    display = raw.get("display") if isinstance(raw.get("display"), dict) else None
    moved = redirects_for(
        raw.get("finishUri") if isinstance(raw.get("finishUri"), str) else "",
        display.get("uri") if display and isinstance(display.get("uri"), str) else "",
        PUBLIC_URL or "http://localhost:3000",
        PUBLIC_GIVEN,
        PORT,
    )
    if moved.get("finishUri"):
        raw["finishUri"] = moved["finishUri"]
    if display and moved.get("displayUri"):
        display["uri"] = moved["displayUri"]
        raw["display"] = display
    return raw


def client():
    global GNAP, GNAP_ERROR
    built = GNAP
    if built is not None:
        return built
    with _GNAP_LOCK:
        if GNAP is None:
            try:
                GNAP = GnapClient.create(GnapClient.resolve(read_raw(), str(CONFIG.parent)))
                GNAP_ERROR = None
            except Exception as err:
                GNAP_ERROR = f"{err.code}: {err}" if isinstance(err, GnapError) else str(err)
                raise
        return GNAP


def application_grant():
    """The application's own client-only grant (no person, no interaction),
    which the Shared Signals stream is polled with. Single-flight: one request
    when it is missing or about to expire, shared by every caller."""
    global _APP_GRANT
    grant = _APP_GRANT
    if grant is not None and not _expiring(grant):
        return grant
    with _APP_GRANT_LOCK:
        grant = _APP_GRANT
        if grant is not None and not _expiring(grant):
            return grant
        started = client().request_grant(subject=False, interact=False)
        if started.grant is None:
            raise GnapError("protocol", "the grant server did not issue the application its own grant without interaction (gnapSkipInteraction)")
        _APP_GRANT = started.grant
        return _APP_GRANT


def drop_application_grant(info):
    """The receiver's on_unauthorized: the transmitter answered 401 to the
    application's own grant (revoked, expired, or its grant finalized). Drop it,
    so the next poll's headers request a new one. Only the grant whose token was
    sent is dropped: a 401 that arrives after another caller already replaced it
    leaves the new grant alone."""
    global _APP_GRANT
    sent = str((info or {}).get("authorization") or "")
    with _APP_GRANT_LOCK:
        grant = _APP_GRANT
        if grant is None:
            return False
        if sent and sent != f"GNAP {grant.access_token}":
            return False
        _APP_GRANT = None
    print("ssf: the transmitter refused the application's grant (401); a new one is requested for the next poll")
    return True


def _expiring(grant):
    expires_at = getattr(grant, "expires_at", None)
    return expires_at is not None and expires_at - _APP_GRANT_MARGIN_MS <= time.time() * 1000


def _ssf_headers(request):
    return client().authorization_headers(application_grant(), request["method"], request["url"], request.get("body"))


def _end_local(ids):
    """Ends these local sessions everywhere: the page's and the stream's."""
    for one in ids:
        SESSION.pop(one, None)
        if RECEIVER is not None:
            try:
                RECEIVER.untrack(one)
            except Exception as err:
                print(f"ssf: untrack: {err}")


def _end_unmatched(event):
    """iya-sts names its sign-on session in a session-revoked event, and a
    GNAP sign-in that recorded no IdP session id matches no session by it.
    Such a sign-in ends when the event's subject is its person (or email);
    nobody else's does."""
    if event.type != EVENT.session_revoked or event.sessions:
        return
    subject = event.subject or {}
    ids = []
    if subject.get("person"):
        ids.extend(INDEX.by_person(subject["person"]))
    elif subject.get("email"):
        ids.extend(INDEX.by_email(subject["email"]))
    ids = [one for one in ids if not getattr(INDEX.get(one), "idp_session", None)]
    if ids:
        print(f"ssf: a session-revoked for its person ended {len(ids)} local session(s) with no IdP session id")
        _end_local(ids)


def try_client():
    try:
        return client()
    except Exception:
        return None


def _signals_wanted():
    try:
        raw = json.loads(CONFIG.read_text(encoding="utf-8"))
    except Exception:
        return None
    if raw.get("signals") is False:
        return None
    ssf = raw.get("ssf") if isinstance(raw.get("ssf"), dict) else None
    if not ssf or not ssf.get("transmitter"):
        return None
    return ssf


def _remember_event(event):
    EVENTS.append({"type": event.type, "jti": event.jti})
    _end_unmatched(event)


def _subject_label(person):
    """The username a page shows: the assertion's username, then preferred_username, never sub first."""
    if person is None:
        return None
    claims = getattr(person, "claims", None) or {}
    username = claims.get("username") if isinstance(claims, dict) else None
    if isinstance(username, str) and username:
        return username
    for name in ("preferred_username", "email", "name", "uid", "sub"):
        value = getattr(person, name, None)
        if isinstance(value, str) and value:
            return value
    return None


def start_receiver():
    """Starts the Shared Signals receiver once, authenticated with the
    application's own grant. A failed start is tried again by the next
    sign-in."""
    global RECEIVER, RECEIVER_STATE
    wanted = _signals_wanted()
    if not wanted:
        if not RECEIVER_STATE:
            RECEIVER_STATE = "not configured (no ssf block in the configuration file)"
        return None
    if RECEIVER is not None:
        return RECEIVER
    with _RECEIVER_LOCK:
        if RECEIVER is not None:
            return RECEIVER
        interval = wanted.get("pollIntervalMs") or 5000

        def ended(ids, event):
            for one in ids:
                SESSION.pop(one, None)

        gnap = client()
        receiver = SignalsReceiver(
            wanted["transmitter"],
            ended,
            tls=gnap.tls(),
            headers=_ssf_headers,
            on_unauthorized=drop_application_grant,
            description=f"gnap-caep-risc demo ({gnap.config.application})",
            poll_interval_ms=interval,
            session_index=INDEX,
            add_subjects=getattr(gnap.config, "add_subjects", True),
        )
        if gnap.pep() is not None:
            receiver.use_pep(gnap.pep())
        receiver.on("*", _remember_event)
        try:
            receiver.start()
            stream = receiver.stream or {}
            RECEIVER_STATE = f"polling stream {stream.get('stream_id')} at {wanted['transmitter']}"
            RECEIVER = receiver
        except Exception as err:
            print(f"ssf: not started: {err}")
            RECEIVER_STATE = f"not running: {err}"
        return RECEIVER


def _watch(local_id, grant, person):
    start_receiver()
    if RECEIVER is None or person is None or not local_id:
        return
    if not getattr(person, "sid", None):
        print("ssf: the sign-in has no IdP session id; an ending event still clears this local session")
    RECEIVER.track(tracked_from_person(local_id, person, grant.expires_at))


def _pep_on():
    gnap = try_client()
    return gnap is not None and gnap.pep() is not None


def _shell(title, body, signed_in=False, who=""):
    nav = ""
    menu = ""
    if signed_in:
        links = ['<a href="/">Demo home</a>']
        if _pep_on():
            links.append('<a href="/attribute-protected">Attribute-protected</a>')
            links.append('<a href="/orders/42">Order 42</a>')
        nav = '<nav class="site-nav">' + "".join(links) + "</nav>"
        label = _esc(who) if who else "Account"
        menu = (
            f'<details class="acct-menu"><summary>{label}</summary>'
            '<form action="/logout" method="post"><button type="submit">Sign out</button></form>'
            "</details>"
        )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{_esc(title)}</title>
<link rel="stylesheet" href="/styles.css">
</head>
<body>
<header>{nav}{menu}</header>
<main>
{body}
</main>
</body>
</html>
"""


def _page(title, body):
    return _shell(title, body)


def _esc(value):
    return (str(value).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;"))


def _fact_text(value):
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return value
    if isinstance(value, (int, float)):
        if isinstance(value, float) and value.is_integer():
            return str(int(value))
        return str(value)
    return json.dumps(value, default=str, separators=(",", ":"))


def _tabs(active, count):
    def tab(name, label):
        current = ' aria-current="page"' if name == active else ""
        selected = "true" if name == active else "false"
        return f'<a class="page-tab" role="tab" href="/?tab={name}" aria-selected="{selected}"{current}>{label}</a>'

    shown = f'<span class="count" id="signal-count">{count or ""}</span>'
    return (
        '<nav class="page-tabs" role="tablist" aria-label="Sections">'
        + tab("identity", "Identity")
        + tab("events", "CAEP &amp; RISC events " + shown)
        + tab("pep", "Policy enforcement")
        + "</nav>"
    )


def _panel(tab, content):
    return f'<div role="tabpanel" id="panel" data-tab="{tab}">{content}</div>'


def _events_panel(events, state, verify):
    if verify == "sent":
        notice = '<p class="notice">A verification event was requested; it appears below when the transmitter sends it.</p>'
    elif verify in ("refused", "failed"):
        notice = '<p class="problem">The transmitter refused the verification request.</p>'
    else:
        notice = ""
    items = []
    for event in reversed(list(events)):
        event_type = event.get("type") if isinstance(event, dict) else ""
        jti = event.get("jti") if isinstance(event, dict) else None
        text = "" if event_type is None else str(event_type)
        if "verification" in text.lower():
            jti_row = f"<p><small>jti {_esc(jti)}</small></p>" if jti else ""
            outcome = "about the stream: the verification this session asked for"
            items.append(
                f'<li class="log-item"><div class="log-top"><strong>{_esc(text)}</strong></div>'
                f'<p class="log-outcome">{_esc(outcome)}</p>{jti_row}</li>'
            )
        else:
            items.append(f"<li><p>{_esc(text)}</p></li>")
    log = f'<ol class="log" id="log">{"".join(items)}</ol>'
    empty = "" if items else '<p class="empty" id="log-empty">No CAEP or RISC event yet.</p>'
    return (
        f'<section class="card"><h2>Shared Signals stream</h2>{notice}'
        f"<p><small>Shared Signals: {_esc(state)}</small></p>"
        '<form method="post" action="/signals/verify" class="inline" id="verify-form">'
        '<button type="submit">Request verification event</button></form></section>'
        f'<section class="card"><h2>Event log</h2>{log}{empty}</section>'
    )


def _pep_pick(status, *names):
    for name in names:
        if isinstance(status, dict) and name in status and status[name] is not None:
            return status[name]
    return None


def _pep_text(value):
    if value is None or value == "":
        return "—"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, (int, float)):
        if isinstance(value, float) and value == int(value):
            return str(int(value))
        return str(value)
    if isinstance(value, str):
        return value
    return "—"


def _pep_mode(status):
    value = _pep_pick(status, "mode", "Mode")
    if isinstance(value, dict):
        value = value.get("value", value.get("name", ""))
    text = str(value or "").lower()
    if "." in text:
        text = text.rsplit(".", 1)[-1]
    return text


def _pep_duration(value, ago):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return "—"
    seconds = max(0, int(value) // 1000)
    if seconds == 0:
        return "just now" if ago else "now"
    if seconds < 120:
        body = f"{seconds} s"
    elif seconds < 7200:
        body = f"{seconds // 60} min {seconds % 60} s"
    else:
        body = f"{seconds // 3600} h {(seconds % 3600) // 60} min"
    return f"{body} ago" if ago else f"in {body}"


def _pep_micros(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return "—"
    if value >= 1000:
        return f"{value / 1000:.1f} ms"
    return f"{int(value)} µs"


def _pep_row(label, value):
    return f"<tr><th>{_esc(label)}</th><td>{_esc(value)}</td></tr>"


def _pep_pane(pane_id, title, rows):
    body = "".join(_pep_row(label, value) for label, value in rows)
    return (
        f'<details class="card pane" id="{pane_id}" open><summary><h2>{_esc(title)}</h2></summary>'
        f'<table class="facts">{body}</table></details>'
    )


def _policy_panel(status):
    """The same PEP stats the Rust demos report. No PEP is still a tab."""
    heading = "<h2>Policy enforcement</h2>"
    if status is None:
        return heading + "<p>No policy enforcement point is configured.</p>"
    if not isinstance(status, dict):
        status = {"status": status}
    local = _pep_mode(status) == "local"
    decisions = _pep_pick(status, "decisions", "Decisions")
    if isinstance(decisions, dict):
        total = decisions.get("total")
        allowed = _pep_pick(status, "allowed", "Allowed")
        if allowed is None:
            allowed = decisions.get("allowed")
        refused = _pep_pick(status, "refused", "Refused")
        if refused is None:
            refused = decisions.get("denied")
    else:
        total = decisions
        allowed = _pep_pick(status, "allowed", "Allowed")
        refused = _pep_pick(status, "refused", "Refused")
        if refused is None:
            refused = _pep_pick(status, "denied", "Denied")
    decision_rows = [
        ("Decisions", _pep_text(total)),
        ("Allowed", _pep_text(allowed)),
        ("Denied", _pep_text(refused)),
        ("Unavailable (no decision; refused)", _pep_text(_pep_pick(status, "unavailable", "Unavailable"))),
        ("Stopped by an obligation", _pep_text(_pep_pick(status, "undischargeable", "Undischargeable"))),
        ("Mean time per decision", _pep_micros(_pep_pick(status, "meanDecisionMicros", "mean_decision_micros", "MeanDecisionMicros"))),
        ("Slowest decision", _pep_micros(_pep_pick(status, "maxDecisionMicros", "max_decision_micros", "MaxDecisionMicros"))),
    ]
    if not local:
        entries = _pep_text(_pep_pick(status, "permitCacheEntries", "permit_cache_entries", "PermitCacheEntries"))
        hits = _pep_text(_pep_pick(status, "permitCacheHits", "permit_cache_hits", "PermitCacheHits"))
        decision_rows.append(("Permit cache", f"{entries} held, {hits} answered from it"))

    def since(*names):
        return _pep_duration(_pep_pick(status, *names), True)

    def until(*names):
        return _pep_duration(_pep_pick(status, *names), False)

    policy_rows = [
        ("Policies held", _pep_text(_pep_pick(status, "policyCount", "policy_count", "PolicyCount")) if local else "— (central mode: iya-sts decides)"),
        ("Last policy update", since("sincePolicyUpdateMs", "sincePolicyUpdate", "since_policy_update", "SincePolicyUpdate")),
        ("Last pull (changed or not)", since("sinceLastPullMs", "sinceLastPull", "since_last_pull", "SinceLastPull")),
        ("Next scheduled pull", until("untilNextPullMs", "untilNextPull", "until_next_pull", "UntilNextPull")),
        ("Pulls", "{} ({} brought changes, {} failed)".format(
            _pep_text(_pep_pick(status, "pulls", "Pulls")),
            _pep_text(_pep_pick(status, "pullsChanged", "pulls_changed", "PullsChanged")),
            _pep_text(_pep_pick(status, "pullFailures", "pull_failures", "PullFailures")),
        )),
        ("Policy-change events", "{} acted on, {} for another PEP; last {}".format(
            _pep_text(_pep_pick(status, "eventsReceived", "events_received", "EventsReceived")),
            _pep_text(_pep_pick(status, "eventsIgnored", "events_ignored", "EventsIgnored")),
            since("sinceLastEventMs", "sinceLastEvent", "since_last_event", "SinceLastEvent"),
        )),
        ("Catalogue claims sent", _pep_text(_pep_pick(status, "catalogueSubjectProperties", "catalogue_subject_properties", "CatalogueSubjectProperties"))),
    ]
    if local:
        policy_rows.append(("Policy set version", _pep_text(_pep_pick(status, "syncToken", "sync_token", "SyncToken"))))
    policy_rows.append(("Catalogue version", _pep_text(_pep_pick(status, "catalogueToken", "catalogue_token", "CatalogueToken"))))
    up = until("uptimeMs", "uptime", "Uptime")
    if up.startswith("in "):
        up = up[3:]
    pep_rows = [
        ("Name", _pep_text(_pep_pick(status, "name", "Name"))),
        ("Mode", _pep_text(_pep_mode(status) or None)),
        ("Application", _pep_text(_pep_pick(status, "application", "Application"))),
        ("iya-sts", _pep_text(_pep_pick(status, "pdpUrl", "pdp_url", "PDPURL"))),
        ("Registered", _pep_text(_pep_pick(status, "registered", "Registered"))),
        ("Running", "{} (up {})".format(_pep_text(_pep_pick(status, "running", "Running")), up)),
        ("Policy-change events on the stream", _pep_text(_pep_pick(status, "eventStream", "event_stream", "EventStream"))),
        ("Protocol version", _pep_text(_pep_pick(status, "protocolVersion", "protocol_version", "ProtocolVersion"))),
        ("Key thumbprint", _pep_text(_pep_pick(status, "keyThumbprint", "key_thumbprint", "KeyThumbprint"))),
    ]
    control_rows = [
        ("Heartbeats", "{} ({} failed)".format(
            _pep_text(_pep_pick(status, "heartbeats", "Heartbeats")),
            _pep_text(_pep_pick(status, "heartbeatFailures", "heartbeat_failures", "HeartbeatFailures")),
        )),
        ("Last heartbeat", since("sinceLastHeartbeatMs", "sinceLastHeartbeat", "since_last_heartbeat", "SinceLastHeartbeat")),
        ("Next heartbeat", until("untilNextHeartbeatMs", "untilNextHeartbeat", "until_next_heartbeat", "UntilNextHeartbeat")),
        ("Registrations", _pep_text(_pep_pick(status, "registrations", "Registrations"))),
        ("Decision records", "{} queued, {} sent, {} dropped".format(
            _pep_text(_pep_pick(status, "recordsQueued", "records_queued", "RecordsQueued")),
            _pep_text(_pep_pick(status, "recordsShipped", "records_shipped", "RecordsShipped")),
            _pep_text(_pep_pick(status, "recordsDropped", "records_dropped", "RecordsDropped")),
        )),
    ]
    problems = _pep_pick(status, "lastError", "last_error", "LastError", "problems")
    problem = ""
    if isinstance(problems, str) and problems:
        problem = (
            '<details class="card pane" id="pep-problems" open><summary><h2>Problems</h2></summary>'
            f'<p class="problem">{_esc(problems)}</p></details>'
        )
    return (
        heading
        + problem
        + _pep_pane("pep-decisions", "Decisions", decision_rows)
        + _pep_pane("pep-cached-policy", "Cached policy", policy_rows)
        + _pep_pane("pep-the-pep", "The PEP", pep_rows)
        + _pep_pane("pep-control-plane", "Control plane", control_rows)
    )




def _status_field(raw, *names):
    if raw is None:
        return None
    for name in names:
        if isinstance(raw, dict) and name in raw:
            return raw[name]
        if not isinstance(raw, dict) and hasattr(raw, name):
            return getattr(raw, name)
    return None


def _pep_page_status():
    gnap = try_client()
    pep = None if gnap is None else gnap.pep()
    if pep is None:
        return None
    # status_view is what /live-status publishes. The policy tab also shows the
    # decision counters the PEP keeps, which that view leaves out.
    view = dict(status_view(pep))
    raw = pep.status() if callable(getattr(pep, "status", None)) else None
    if isinstance(raw, dict):
        fields = raw
    else:
        try:
            fields = {key: value for key, value in vars(raw).items() if not str(key).startswith("_")}
        except TypeError:
            fields = {}
    for key, value in fields.items():
        if key not in view:
            view[key] = value
    return view


def _identity_panel(person, who):
    pairs = (
        ("Subject", getattr(person, "sub", None)),
        ("Issuer", getattr(person, "iss", None)),
        ("Email", getattr(person, "email", None)),
        ("Name", getattr(person, "name", None)),
        ("Username", who),
        ("acr", getattr(person, "acr", None)),
    )
    rows = "".join(
        f"<tr><th>{_esc(name)}</th><td>{_esc(value)}</td></tr>"
        for name, value in pairs
        if isinstance(value, str) and value
    )
    if not rows:
        return "<p>Signed in.</p>"
    return f'<table class="facts">{rows}</table>'


def _asked_tab(path):
    query = parse_qs(urlsplit(path).query)
    asked = (query.get("tab") or [""])[0]
    tab = asked if asked in ("events", "pep") else "identity"
    verify = (query.get("verify") or [""])[0]
    return tab, verify


class Demo(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        print("%s - %s" % (self.address_string(), fmt % args))

    def _read(self):
        length = int(self.headers.get("content-length") or 0)
        return self.rfile.read(length) if length else b""

    def _send(self, status, body, headers=None, code=None):
        raw = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(status)
        extra = headers or {}
        if "content-type" not in {name.lower() for name in extra}:
            self.send_header("content-type", "text/html; charset=utf-8")
        for name, value in extra.items():
            if isinstance(value, list):
                for item in value:
                    self.send_header(name, item)
            else:
                self.send_header(name, value)
        self.send_header("content-length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _static(self, name, content_type):
        path = PUBLIC / name
        if not path.is_file():
            self._send(404, _page("Not found", "<h1>Not found</h1>"))
            return
        self._send(200, path.read_bytes(), {"content-type": content_type, "cache-control": "max-age=300"})

    def do_GET(self):
        self._route("GET")

    def do_POST(self):
        self._route("POST")

    def _route(self, method):
        path = urlsplit(self.path).path
        query = parse_qs(urlsplit(self.path).query)
        try:
            if path == "/healthz" and method == "GET":
                self._send(200, "ok", {"content-type": "text/plain"})
                return
            if path == "/live-status" and method == "GET":
                self._live_status()
                return
            if path == "/pep-status" and method == "GET":
                self._pep_status()
                return
            if path == "/styles.css" and method == "GET":
                self._static("styles.css", "text/css; charset=utf-8")
                return
            if path == "/app.js" and method == "GET":
                self._static("app.js", "text/javascript; charset=utf-8")
                return
            if path == "/" and method == "GET":
                self._home()
                return
            if path == "/login" and method == "GET":
                self._login()
                return
            if path == "/callback" and method == "GET":
                self._callback(query)
                return
            if path == "/logout" and method == "POST":
                self._logout()
                return
            if path == "/signals/verify" and method == "POST":
                self._verify()
                return
            if path == "/gnap/push" and method == "POST":
                self._push()
                return
            if path == "/attribute-protected":
                # attr1 is the resource the policy reads. An empty id is refused before the policy is asked.
                self._protected(method, "read", "attribute-protected", "attr1")
                return
            if path.startswith("/orders/"):
                order_id = path[len("/orders/"):]
                if order_id and "/" not in order_id:
                    action = "read" if method == "GET" else "write"
                    self._protected(method, action, "order", order_id)
                    return
            self._send(404, _page("Not found", "<h1>Not found</h1>"))
        except Exception as err:
            print(err)
            self._send(500, _page("Error", f"<h1>Something went wrong</h1><p>{_esc(err)}</p><p><a href=\"/\">Home</a></p>"))

    def _session(self):
        token = _cookie(self.headers.get("cookie"), SESSION_COOKIE)
        opened = unseal(token)
        if not isinstance(opened, dict):
            return None
        return SESSION.get(opened.get("id"))

    def _live_status(self):
        session = self._session()
        person = session["person"] if session else None
        body = {
            "signedIn": bool(session),
            "subject": _subject_label(person),
            "receiver": RECEIVER_STATE,
            "events": [{"type": item.get("type"), "jti": item.get("jti")} for item in list(EVENTS)],
        }
        gnap = try_client()
        if gnap is not None and gnap.pep() is not None:
            body["pep"] = status_view(gnap.pep())
        self._send(200, json.dumps(body), {"content-type": "application/json", "cache-control": "no-store"})

    def _pep_status(self):
        if not self._session():
            self._send(401, json.dumps({"error": "sign in first"}), {"content-type": "application/json", "cache-control": "no-store"})
            return
        gnap = try_client()
        view = status_view(gnap.pep()) if gnap is not None and gnap.pep() is not None else {}
        body = {
            "registered": bool(view.get("registered")),
            "mode": view.get("mode") or "",
            "policy": {"held": bool(view.get("holdsPolicy"))},
        }
        self._send(200, json.dumps(body), {"content-type": "application/json", "cache-control": "no-store"})

    def _protected(self, method, action, resource_type, resource_id):
        session = self._session()
        if not session:
            self._send(401, _page("Sign in first", '<h1>Sign in first</h1><p><a class="button primary" href="/login">Sign in</a></p>'), {"cache-control": "no-store"})
            return
        person = session["person"]
        who = _subject_label(person) or getattr(person, "sub", "") or ""
        decision = client().decide_grant(session["grant"], make_access(action, resource_type, resource_id))
        status = decision_http_status(decision)
        if resource_type == "attribute-protected":
            text = "The PEP permitted it: your attr1 is abc123." if status == 200 else "The PEP denied it."
            title = "Attribute-protected"
        elif action == "write":
            text = f"The PEP denied <code>write</code> on order {_esc(resource_id)}" if status != 200 else "The PEP permitted read."
            title = f"Order {resource_id}"
        else:
            text = "The PEP permitted read." if status == 200 else "The PEP denied it."
            title = f"Order {resource_id}"
        why = "" if status == 200 else f"<p>{_esc(decision_why(decision))}</p>"
        body = f"<h1>{_esc(title)}</h1><p>{text}</p>{why}"
        self._send(status, _shell(title, body, signed_in=True, who=who), {"cache-control": "no-store"})

    def _home(self):
        gnap = try_client()
        session = self._session()
        if session:
            person = session["person"]
            who = _subject_label(person) or getattr(person, "sub", "") or ""
            tab, verify = _asked_tab(self.path)
            events = list(EVENTS)
            if tab == "events":
                content = _events_panel(events, RECEIVER_STATE, verify)
            elif tab == "pep":
                content = _policy_panel(_pep_page_status())
            else:
                content = _identity_panel(person, who)
            body = f"<h1>Signed in as {_esc(who)}</h1>{_tabs(tab, len(events))}{_panel(tab, content)}"
            self._send(200, _shell("Signed in", body, signed_in=True, who=who), {"cache-control": "no-store"})
            return
        problem = "" if gnap else f"<p>The GNAP client is not configured yet: {_esc(GNAP_ERROR or 'the key could not be read')}. Generate the key at the privateKey path, then run scripts/configure_iya_sts.py.</p>"
        link = '<p><a class="button primary" href="/login">Sign in</a></p>' if gnap else ""
        self._send(200, _page("GNAP demo", f"<h1>GNAP CAEP RISC demo</h1>{problem}{link}"), {"cache-control": "no-store"})

    def _login(self):
        try:
            started = client().request_grant()
        except Exception as err:
            self._send(400, _page("Sign-in failed", f"<h1>Sign-in failed</h1><p>{_esc(err)}</p><p><a href=\"/\">Start again</a></p>"))
            return
        if started.grant is not None:
            self._place(started.grant)
            return
        pending = seal({"ids": [started.pending.id]})
        secure = ""
        finish = getattr(client().config, "finish_uri", "") or ""
        if finish.startswith("https:"):
            secure = "; Secure"
        self._send(302, "", {
            "location": started.redirect_url,
            "set-cookie": f"{PENDING_COOKIE}={pending}; Path=/callback; Max-Age=600; HttpOnly; SameSite=Lax{secure}",
            "cache-control": "no-store",
        })

    def _callback(self, query):
        pending = unseal(_cookie(self.headers.get("cookie"), PENDING_COOKIE))
        ids = pending.get("ids") if isinstance(pending, dict) else []
        flat = {key: values[0] for key, values in query.items() if values}
        clear = f"{PENDING_COOKIE}=; Path=/callback; Max-Age=0; HttpOnly; SameSite=Lax"
        try:
            done = client().finish_redirect(flat, ids or [])
            if done.grant.subject is None:
                raise GnapError("validation", "the grant has no subject")
            self._place(done.grant, clear)
        except Exception as err:
            print(f"sign-in refused: {err}")
            self._send(400, _page("Sign-in failed", f"<h1>Sign-in failed</h1><p>{_esc(err)}</p><p><a href=\"/\">Start again</a></p>"), {"set-cookie": clear})

    def _place(self, grant, extra=None):
        local = secrets.token_urlsafe(12)
        SESSION[local] = {"person": grant.subject, "grant": grant}
        if grant.subject is not None:
            _watch(local, grant, grant.subject)
        cookies = [f"{SESSION_COOKIE}={seal({'id': local})}; Path=/; HttpOnly; SameSite=Lax{_secure()}"]
        if extra:
            cookies.append(extra)
        self._send(303, "", {"location": "/", "set-cookie": cookies, "cache-control": "no-store"})

    def _logout(self):
        token = _cookie(self.headers.get("cookie"), SESSION_COOKIE)
        opened = unseal(token)
        if isinstance(opened, dict):
            local = opened.get("id")
            session = SESSION.pop(local, None)
            if session and RECEIVER is not None and local:
                try:
                    RECEIVER.untrack(local)
                except Exception:
                    pass
            if session:
                try:
                    client().revoke(session["grant"])
                except Exception as err:
                    print(f"revoke: {err}")
        self._send(303, "", {
            "location": "/",
            "set-cookie": f"{SESSION_COOKIE}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax{_secure()}",
            "cache-control": "no-store",
        })

    def _verify(self):
        """POST /signals/verify. Calls SignalsReceiver.verify, then returns to the events tab."""
        if not self._session():
            self._send(303, "", {"location": "/", "cache-control": "no-store"})
            return
        outcome = "refused"
        if RECEIVER is not None:
            try:
                RECEIVER.verify(secrets.token_urlsafe(12))
                outcome = "sent"
            except Exception as err:
                print(f"ssf: verification request refused: {err}")
        if "application/json" in (self.headers.get("accept") or ""):
            status = 202 if outcome == "sent" else 502
            self._send(status, json.dumps({"outcome": outcome}), {"content-type": "application/json", "cache-control": "no-store"})
            return
        self._send(303, "", {"location": f"/?tab=events&verify={outcome}", "cache-control": "no-store"})

    def _push(self):
        try:
            text = self._read().decode()
            done = client().finish_push(json.loads(text) if text else None)
            if done.grant.subject is not None:
                _watch(done.grant.grant_id or done.grant.subject.sub, done.grant, done.grant.subject)
            self._send(204, "", {"cache-control": "no-store"})
        except Exception as err:
            self._send(400, json.dumps({"error": str(err)}), {"content-type": "application/json"})


def _secure():
    """"; Secure" when the demo is served over https: its finish URI's scheme,
    else PUBLIC_URL's."""
    gnap = try_client()
    finish = (getattr(gnap.config, "finish_uri", "") or "") if gnap is not None else ""
    origin = finish or PUBLIC_URL
    return "; Secure" if origin.startswith("https:") else ""


def main():
    # The client and the receiver are built before the server listens; when
    # the grant server is not ready yet, the first request that needs either
    # builds it, under its lock.
    try:
        client()
        start_receiver()
    except Exception as err:
        print(f"not ready yet: {err}")
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Demo)
    print(f"gnap-caep-risc demo on port {PORT}, configuration {CONFIG}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        if RECEIVER is not None:
            RECEIVER.stop()
        if GNAP is not None and GNAP.pep() is not None:
            try:
                GNAP.pep().stop()
            except Exception:
                pass
        server.shutdown()


if __name__ == "__main__":
    main()
