# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT

from gnap_caep_risc import person_from

CHECK = {
    "id_token_issuer": "https://as.example",
    "audiences": [],
    "clock_tolerance_sec": 0,
    "keys": lambda: [],
}


def test_uid_from_account_keeps_the_protocol_subject():
    person = person_from({
        "sub_ids": [
            {"format": "iss_sub", "iss": "https://as.example", "sub": "urn:uuid:abc"},
            {"format": "account", "uri": "acct:gnap-demo-user@localhost:8081"},
        ],
    }, CHECK)
    assert person.sub == "urn:uuid:abc"
    assert person.iss == "https://as.example"
    assert person.uid == "gnap-demo-user"


def test_percent_decodes_the_user_part_and_keeps_invalid_encoding():
    decoded = person_from({"sub_ids": [{"format": "account", "uri": "acct:ada%20lovelace@idp.example"}]}, CHECK)
    assert decoded.sub == "acct:ada%20lovelace@idp.example"
    assert decoded.uid == "ada lovelace"
    kept = person_from({"sub_ids": [{"format": "account", "uri": "acct:%E0%A4%A@idp.example"}]}, CHECK)
    assert kept.uid == "%E0%A4%A"


def test_uid_stays_unset_without_an_account_identifier():
    person = person_from({"sub_ids": [{"format": "iss_sub", "iss": "https://as.example", "sub": "urn:uuid:abc"}]}, CHECK)
    assert person.uid is None
    assert person.sub == "urn:uuid:abc"


def test_an_email_is_verified_only_by_the_json_true():
    import time


    from gnap_caep_risc.ssf.session import tracked_from_person
    from test_ssf import JWK, jws

    check = dict(CHECK, keys=lambda: [JWK])
    for value, verified in ((True, True), ("true", False), (1, False), (None, False)):
        claims = {"iss": "https://as.example", "sub": "urn:uuid:eve", "exp": int(time.time()) + 300,
                  "email": "eve@example.com"}
        if value is not None:
            claims["email_verified"] = value
        person = person_from({
            "sub_ids": [{"format": "iss_sub", "iss": "https://as.example", "sub": "urn:uuid:eve"}],
            "assertions": [{"format": "id_token", "value": jws(claims)}],
        }, check)
        assert person.assertion_verified is True and person.email == "eve@example.com"
        assert person.email_verified is verified, value
        tracked = tracked_from_person("L-e1", person)
        assert tracked.email == ("eve@example.com" if verified else None), value
