# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT

"""The AuthZEN table, decided in local mode against a stub realm.

The table is ``tests/authzen_cases.json``. A textual ``localDefect`` or
``knownLocalDefect`` means any wrong answer is still that defect, and matching
the table's expect fails so the mark comes off. An object defect is compared
with its ``local`` member. This file does not skip when ``iya_pep`` is absent.
"""

import json
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from gnap_caep_risc import GnapClient
from gnap_caep_risc.client import Continuation, Grant
from gnap_caep_risc.pep import decision_kind, decision_why, make_access, status_view
from gnap_caep_risc.subject import Person
from gnap_caep_risc.x509gen import create_self_signed_key_pair

TABLE = Path(__file__).resolve().parent / "authzen_cases.json"
_KINDS = {"permit": "Permit", "deny": "Deny", "unavailable": "Unavailable"}


def _table():
    return json.loads(TABLE.read_text(encoding="utf-8"))


def _text_lines(lines):
    if not isinstance(lines, list):
        return ""
    return "\n".join(line for line in lines if isinstance(line, str))


def _described(document):
    start = document.find("<Policy")
    if start < 0:
        raise AssertionError("a Policy or PolicySet element")
    kind = "PolicySet" if document.startswith("<PolicySet", start) else "Policy"
    marker = kind + 'Id="'
    at = document.find(marker, start)
    if at < 0:
        raise AssertionError("a policy document has no " + marker)
    at += len(marker)
    end = document.find('"', at)
    if end < 0:
        raise AssertionError("a policy document has no " + marker)
    return document[at:end], kind


def _xml(text):
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def _pip_answer(directory, query):
    subject = ""
    marker = query.find('subject:subject-id"')
    if marker >= 0:
        value = query.find("<AttributeValue", marker)
        if value >= 0:
            open_at = query.find(">", value)
            close_at = -1 if open_at < 0 else query.find("<", open_at + 1)
            if open_at >= 0 and close_at > open_at:
                subject = query[open_at + 1:close_at]
    attributes = []
    row = directory.get(subject) if isinstance(directory, dict) else None
    if isinstance(row, dict):
        for key, raw in row.items():
            text = raw if isinstance(raw, str) else ""
            attributes.append(
                f'<Attribute AttributeId="{_xml(str(key))}" IncludeInResult="false">'
                f'<AttributeValue DataType="http://www.w3.org/2001/XMLSchema#string">{_xml(text)}</AttributeValue>'
                "</Attribute>"
            )
    return (
        '<PIPResponse xmlns="urn:sts:xacml:pip:1.0">'
        '<Attributes xmlns="urn:oasis:names:tc:xacml:3.0:core:schema:wd-17" '
        'Category="urn:oasis:names:tc:xacml:1.0:subject-category:access-subject">'
        + "".join(attributes)
        + "</Attributes></PIPResponse>"
    )


class _Realm:
    def __init__(self, group, table):
        self.name = "az"
        self.directory = table.get("directory") if isinstance(table.get("directory"), dict) else {}
        self.seen = []
        self._lock = threading.Lock()
        policies = {
            "syncToken": "p1",
            "root": "",
            "policies": [],
            "withheld": [],
            "note": "",
        }
        for policy in group.get("policies") or []:
            document = _text_lines(policy.get("xacml"))
            assert document, "a policy of " + str(group.get("application")) + " has no xacml in the table"
            policy_id, kind = _described(document)
            policies["policies"].append({
                "name": policy.get("name") if isinstance(policy.get("name"), str) else "own",
                "policyId": policy_id,
                "kind": kind,
                "version": "1.0",
                "isRoot": policy.get("root") is True,
                "description": "",
                "document": document,
            })
        catalogue = {
            "syncToken": "c1",
            "realm": self.name,
            "rows": table.get("catalogue"),
            "settings": {"obligationsProfile": table.get("obligationsProfile")},
            "fgaApplications": [group.get("application")] if group.get("fga") is True else [],
        }
        self._policies = json.dumps(policies).encode()
        self._catalogue = json.dumps(catalogue).encode()
        realm = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                return

            def do_DELETE(self):
                self._handle()

            def do_GET(self):
                self._handle()

            def do_POST(self):
                self._handle()

            def _handle(self):
                length = int(self.headers.get("content-length") or 0)
                request = self.rfile.read(length).decode("utf-8", "replace") if length else ""
                path = self.path.split("?", 1)[0]
                prefix = "/realm/" + realm.name
                if path.startswith(prefix):
                    path = path[len(prefix):]
                method = self.command
                with realm._lock:
                    realm.seen.append(method + " " + path)
                if path.startswith("/gnap/continue/") and method == "DELETE":
                    self._reply(204, b"")
                    return
                if path == "/oauth2/token":
                    self._reply(200, b'{"access_token":"pep-token","token_type":"DPoP","expires_in":300}')
                    return
                if path == "/xacml/pep/register":
                    identity = '{"registered":true,"identity":"uid=pep-' + realm.name + ',ou=users,dc=example,dc=com"}'
                    self._reply(201, identity.encode())
                    return
                if path == "/xacml/pep/heartbeat":
                    self._reply(200, b'{"acknowledged":true,"current":true}')
                    return
                if path == "/xacml/pep/authzen-catalogue":
                    self._reply(200, realm._catalogue)
                    return
                if path == "/xacml/pep/policies":
                    self._reply(200, realm._policies)
                    return
                if path == "/admin-api/pep-audit":
                    self._reply(200, b'{"acknowledged":0}')
                    return
                if path == "/xacml/pip":
                    self._reply(200, _pip_answer(realm.directory, request).encode(), "application/xml")
                    return
                if path == "/access/v1/evaluation":
                    self._reply(500, b'{"error":"this stub decides nothing"}')
                    return
                self._reply(404, b'{"error":"not_found"}')

            def _reply(self, status, body, content_type="application/json"):
                self.send_response(status)
                self.send_header("content-type", content_type)
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                if body and status != 204:
                    self.wfile.write(body)

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._httpd.daemon_threads = True
        self.base = "http://127.0.0.1:" + str(self._httpd.server_address[1])
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    def realm(self):
        return self.base + "/realm/" + self.name

    def close(self):
        self._httpd.shutdown()
        self._httpd.server_close()


def _local_client(table, group, realm):
    client_key = create_self_signed_key_pair("app")
    pep_key = create_self_signed_key_pair("pep")
    directory = Path(tempfile.mkdtemp(prefix="gnap-authzen-"))
    key_file = directory / "pep-key.pem"
    key_file.write_text(pep_key.private_key_pem, encoding="utf-8")
    obligations = [item for item in table.get("supportedObligations") or [] if isinstance(item, str)]
    doc = {
        "grantEndpoint": realm.realm() + "/gnap",
        "application": "gnap-caep-risc-python-demo",
        "privateKey": client_key.private_key_pem,
        "keyProof": "httpsig",
        "allowInsecure": True,
        "pep": {
            "name": "pep-authzen-offline",
            "mode": "local",
            "application": group.get("application") or "",
            "supportedObligations": obligations,
            "signals": False,
            "pollIntervalMs": 2000,
            "heartbeatIntervalMs": 60000,
            "assertionKey": str(key_file),
        },
    }
    return GnapClient.create(GnapClient.resolve(doc, directory))


def _wait_ready(client, what):
    import time
    deadline = time.time() + 30
    while True:
        view = status_view(client.pep())
        policy = view.get("mode") == "central" or view.get("holdsPolicy")
        error = view.get("lastError") or ""
        if view.get("registered") and policy and "pull" not in error:
            return
        assert time.time() < deadline, (
            f"{what}: the PEP did not get ready: registered {view.get('registered')}, "
            f"holdsPolicy {view.get('holdsPolicy')}, lastError {error}"
        )
        time.sleep(0.2)


def _plain(value):
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, dict):
        return {str(key): _plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(item) for item in value]
    items = getattr(value, "items", None)
    if callable(items):
        try:
            return {str(key): _plain(item) for key, item in items()}
        except TypeError:
            pass
    return value


def _member(obj, *names):
    for name in names:
        if isinstance(obj, dict) and name in obj:
            value = obj[name]
        elif hasattr(obj, name):
            value = getattr(obj, name)
        else:
            continue
        if callable(value):
            try:
                value = value()
            except TypeError:
                continue
        return value
    return None


def _decision_name(decision):
    raw = decision_kind(decision).lower()
    return _KINDS.get(raw, decision_kind(decision))


def _answer(decision):
    name = _decision_name(decision)
    out = {"decision": name}
    if name != "Permit":
        return out
    obligations = []
    for item in _member(decision, "obligations") or []:
        kind = _member(item, "kind", "type")
        obligations.append({"type": "" if kind is None else str(kind), "properties": _plain(_member(item, "properties") or {})})
    if obligations:
        out["obligations"] = obligations
    advice = []
    for item in _member(decision, "advice") or []:
        if isinstance(item, str):
            advice.append(item)
        else:
            found = _member(item, "id")
            if found is not None:
                advice.append(str(found))
    if advice:
        out["advice"] = advice
    return out


def _mismatch(case_id, one, decision, got):
    expect = one.get("expect")
    name = None
    defect = None
    if "localDefect" in one and one.get("localDefect") is not None:
        name = "localDefect"
        defect = one.get("localDefect")
    elif "knownLocalDefect" in one and one.get("knownLocalDefect") is not None:
        name = "knownLocalDefect"
        defect = one.get("knownLocalDefect")
    if isinstance(defect, str):
        if got == expect:
            return case_id + ": local now answers as expected; remove " + name
        return None
    want = expect
    if isinstance(defect, dict):
        want = defect.get("local")
    if got == want:
        return None
    why = "" if _decision_name(decision) == "Permit" else decision_why(decision)
    return f"{case_id}: local {json.dumps(got, separators=(',', ':'))} ({why}), expected {json.dumps(want, separators=(',', ':'))}"


def _person(table, one):
    who = table["people"][one["person"]]
    claims = {}
    if isinstance(who.get("claims"), dict):
        claims.update(who["claims"])
    if isinstance(one.get("claims"), dict):
        claims.update(one["claims"])
    for name in one.get("dropClaims") or []:
        claims.pop(name, None)
    uid = who.get("uid") if isinstance(who.get("uid"), str) else None
    preferred = who.get("preferred_username") if isinstance(who.get("preferred_username"), str) else None
    return Person(who["sub"], claims, True, "https://sts.example", uid, None, None, preferred, None)


def _access(one):
    raw = one["access"]
    resource = raw.get("resource") or {}
    return make_access(
        raw.get("action") or "",
        resource.get("type") or "",
        resource.get("id") or "",
        action_properties=raw.get("actionProperties") if isinstance(raw.get("actionProperties"), dict) else None,
        resource_properties=resource.get("properties") if isinstance(resource.get("properties"), dict) else None,
        context=raw.get("context") if isinstance(raw.get("context"), dict) else None,
    )


def _ask(client, realm, table, one):
    import time
    person = _person(table, one)
    access = _access(one)
    if not isinstance(one.get("grant"), str):
        return client.decide(person, access)
    kind = one["grant"]
    grant = Grant("unused", False, [], expires_at=int(time.time() * 1000) + 600_000, subject=person, grant_id=one["id"])
    if kind == "live":
        pass
    elif kind == "no-subject":
        grant.subject = None
    elif kind == "expired":
        grant.expires_at = int(time.time() * 1000) - 1_000
    elif kind == "revoked":
        grant.continuation = Continuation(realm.realm() + "/gnap/continue/" + one["id"], "ct", None)
        client.revoke(grant)
    else:
        raise AssertionError("the table names an unknown grant kind " + kind)
    return client.decide_grant(grant, access)


def test_the_table_decides_as_expected_in_local_mode():
    table = _table()
    realms = []
    clients = []
    realm_of = {}
    client_of = {}
    try:
        for name, group in table["peps"].items():
            realm = _Realm(group, table)
            realms.append(realm)
            client = _local_client(table, group, realm)
            clients.append(client)
            _wait_ready(client, name)
            realm_of[name] = realm
            client_of[name] = client
        failures = []
        ids = set()
        for one in table["cases"]:
            case_id = one["id"]
            assert case_id not in ids, "two cases are called " + case_id
            ids.add(case_id)
            group = one["pep"] if isinstance(one.get("pep"), str) else "main"
            realm = realm_of[group]
            client = client_of.get(group)
            assert client is not None, case_id + ": no pep " + group
            with realm._lock:
                asked = len(realm.seen)
            decision = _ask(client, realm, table, one)
            mismatch = _mismatch(case_id, one, decision, _answer(decision))
            if mismatch:
                failures.append(mismatch)
            if isinstance(one.get("grant"), str) and one["grant"] != "live":
                with realm._lock:
                    evaluated = any(item.endswith("/xacml/pip") for item in realm.seen[asked:])
                assert not evaluated, case_id + ": an ended grant was decided anyway"
        for client in clients:
            assert (status_view(client.pep()).get("lastError") or "") == "", "the stub refused nothing"
        assert not failures, str(len(failures)) + " of " + str(len(table["cases"])) + " cases:\n" + "\n".join(failures)
    finally:
        for client in clients:
            pep = client.pep()
            stop = getattr(pep, "stop", None) if pep is not None else None
            if callable(stop):
                stop()
        for realm in realms:
            realm.close()


def test_the_table_covers_each_kind_of_case():
    table = _table()
    cases = table["cases"]
    decisions = {one["expect"]["decision"] for one in cases if isinstance((one.get("expect") or {}).get("decision"), str)}
    assert decisions == {"Deny", "Permit", "Unavailable"}
    types = {row["dataType"] for row in table["catalogue"] if isinstance(row.get("dataType"), str)}
    for wanted in ("integer", "double", "boolean", "dateTime"):
        assert wanted in types, "a " + wanted + " row"
    assert any(row.get("multiplicity") == "bag" for row in table["catalogue"])
    assert any("." in str(row.get("property") or "") for row in table["catalogue"])
    for grant in ("live", "no-subject", "expired", "revoked"):
        assert any(one.get("grant") == grant for one in cases), "a " + grant + " grant"
    assert any(isinstance((one.get("expect") or {}).get("obligations"), list) for one in cases)
    assert any(
        isinstance(policy.get("references"), list)
        for group in table["peps"].values()
        for policy in group.get("policies") or []
    )
