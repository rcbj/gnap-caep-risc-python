# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""The install script's Iya-Transaction-ID: a fresh identifier, created with the
call's own token, on every operation the /admin-api index marks; none on the
others; a call without one when this iya-sts gives none; and a message that says
what to do when the call is then refused with transaction_required. The HTTP
layer is a stub."""

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import configure_iya_sts  # noqa: E402
from configure_iya_sts import TRANSACTION_HEADER, AdminApi  # noqa: E402

BASE = "https://idp.example"
INDEX = {
    "operations": [
        {"method": "GET", "path": "/admin-api", "operationId": "getIndex", "transaction": None},
        {"method": "POST", "path": "/admin-api/roles/add-member", "operationId": "addRoleMember", "transaction": {"type": "api"}},
        {"method": "POST", "path": "/admin-api/users/set-password", "operationId": "setUserPassword", "transaction": {"type": "api"}},
        {"method": "POST", "path": "/admin-api/config/set", "operationId": "setConfig", "transaction": None},
    ],
}


class Stub:
    """Answers like iya-sts: the index, the transaction create, and each call."""

    def __init__(self, index=INDEX, create=None, enforce=True):
        self.index = index
        self.create = create
        self.enforce = enforce
        self.calls = []
        self.issued = []

    def __call__(self, url, method="GET", headers=None, body=None):
        headers = dict(headers or {})
        self.calls.append({"url": url, "method": method, "headers": headers, "body": body})
        path = url[len(BASE):]
        if path == "/admin-api" and method == "GET":
            if isinstance(self.index, Exception):
                raise self.index
            return {"status": 200, "body": self.index}
        if path == "/admin-api/transactions":
            if self.create is not None:
                return self.create(headers, body)
            identifier = f"txn-{len(self.issued) + 1}"
            self.issued.append({"id": identifier, "token": headers["authorization"], "body": json.loads(body)})
            return {"status": 201, "body": {"ok": True, "transactionId": identifier, "statusHandle": "handle-secret"}}
        marked = any(row["transaction"] and row["path"] == path.split("?", 1)[0] for row in INDEX["operations"])
        if marked and self.enforce and TRANSACTION_HEADER not in headers:
            return {"status": 400, "body": {"error": "transaction_required"}}
        return {"status": 200, "body": {"ok": True}}

    def made(self, suffix):
        return [call for call in self.calls if call["url"].endswith(suffix)]


def test_a_marked_call_carries_a_new_identifier_made_with_its_own_token():
    stub = Stub()
    api = AdminApi(BASE, "main-token", lambda: "security-token", call=stub, log=lambda line: None)
    assert api("/roles/add-member", {"role": "SSF_READ", "kind": "application", "member": "app"})["status"] == 200
    assert api("/roles/add-member", {"role": "SSF_MANAGE", "kind": "application", "member": "app"})["status"] == 200
    sent = stub.made("/roles/add-member")
    assert [call["headers"][TRANSACTION_HEADER] for call in sent] == ["txn-1", "txn-2"]
    assert [issued["body"] for issued in stub.issued] == [{"operation": "addRoleMember", "type": "api"}] * 2
    assert all(issued["token"] == "Bearer main-token" for issued in stub.issued)
    # The index is read once.
    assert len(stub.made("/admin-api")) == 1


def test_an_unmarked_call_carries_no_identifier():
    stub = Stub()
    api = AdminApi(BASE, "main-token", call=stub, log=lambda line: None)
    api("/config/set", {"key": "authn.multipleAccounts", "value": True})
    api("/users?user=x", None, "GET")
    assert stub.issued == []
    assert all(TRANSACTION_HEADER not in call["headers"] for call in stub.made("/config/set"))
    assert all(TRANSACTION_HEADER not in call["headers"] for call in stub.made("/users?user=x"))


def test_the_security_token_makes_its_own_identifier():
    stub = Stub()
    api = AdminApi(BASE, "main-token", lambda: "security-token", call=stub, log=lambda line: None)
    api("/users/set-password", {"user": "u", "password": "p", "passwordConfirm": "p"}, security=True)
    assert stub.issued[0]["token"] == "Bearer security-token"
    assert stub.issued[0]["body"]["operation"] == "setUserPassword"
    assert stub.made("/users/set-password")[0]["headers"]["authorization"] == "Bearer security-token"


def test_an_older_iya_sts_that_refuses_the_create_gets_the_call_without_the_header():
    def forbidden(_headers, _body):
        raise RuntimeError('POST https://idp.example/admin-api/transactions answered 403: {"error": "transaction_forbidden"}')

    lines = []
    stub = Stub(create=forbidden, enforce=False)
    api = AdminApi(BASE, "main-token", call=stub, log=lines.append)
    assert api("/roles/add-member", {"role": "SSF_READ"})["body"] == {"ok": True}
    assert TRANSACTION_HEADER not in stub.made("/roles/add-member")[0]["headers"]
    assert any("without Iya-Transaction-ID" in line for line in lines)


def test_an_unreadable_index_sends_every_call_without_the_header():
    stub = Stub(index=RuntimeError("GET https://idp.example/admin-api answered 403: {}"), enforce=False)
    api = AdminApi(BASE, "main-token", call=stub, log=lambda line: None)
    api("/roles/add-member", {"role": "SSF_READ"})
    api("/roles/add-member", {"role": "SSF_MANAGE"})
    assert stub.issued == []
    assert len(stub.made("/admin-api")) == 1
    assert all(TRANSACTION_HEADER not in call["headers"] for call in stub.made("/roles/add-member"))


def test_transaction_required_without_an_identifier_says_what_to_do():
    stub = Stub(create=lambda _headers, _body: {"status": 403, "body": {"error": "transaction_forbidden"}})
    api = AdminApi(BASE, "main-token", call=stub, log=lambda line: None)
    with pytest.raises(RuntimeError) as refused:
        api("/roles/add-member", {"role": "SSF_READ"})
    message = str(refused.value)
    assert "rcbj/iya-sts#2761" in message
    assert '"key":"transactions.enforce","value":"warn"' in message
    assert "/admin-api/config/set" in message


def test_the_identifier_and_status_handle_are_never_printed(capsys):
    stub = Stub()
    lines = []
    api = AdminApi(BASE, "main-token", call=stub, log=lines.append)
    api("/roles/add-member", {"role": "SSF_READ"})
    printed = capsys.readouterr().out + "\n".join(lines)
    assert "txn-1" not in printed
    assert "handle-secret" not in printed


def test_the_script_sends_its_calls_through_admin_api():
    source = (ROOT / "scripts" / "configure_iya_sts.py").read_text(encoding="utf-8")
    assert "api = AdminApi(base, token, security)" in source
    assert configure_iya_sts.TRANSACTION_HEADER == "Iya-Transaction-ID"
