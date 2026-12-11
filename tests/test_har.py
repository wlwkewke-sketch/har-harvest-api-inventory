import pytest
from conftest import doc_from_entries, har_entry

from har_harvest.har import (
    HarFormatError,
    load_har_file,
    parse_entry,
    parse_har,
    parse_set_cookie,
    split_set_cookie,
)


def test_set_cookie_split_keeps_expires_comma_together():
    value = "a=1; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/, b=2; Secure"
    pieces = split_set_cookie(value)
    assert [parse_set_cookie(p).name for p in pieces] == ["a", "b"]
    assert parse_set_cookie(pieces[0]).secure is False
    assert parse_set_cookie(pieces[1]).secure is True


def test_parse_set_cookie_attributes_case_insensitive():
    record = parse_set_cookie("session_id=x; SECURE; HttpOnly; SameSite=Strict; Path=/v1")
    assert record.name == "session_id"
    assert record.secure is True
    assert record.http_only is True
    assert record.same_site == "Strict"
    assert record.path == "/v1"


def test_parse_set_cookie_without_equals_is_rejected():
    assert parse_set_cookie("just-a-string") is None
    assert parse_set_cookie("=value") is None


def test_response_cookie_header_wins_over_cookies_array():
    entry = har_entry(
        response_headers=[{"name": "Set-Cookie", "value": "sid=fake; Secure"}],
        response_cookies=[{"name": "sid", "value": "fake", "secure": False}],
    )
    parsed, reason = parse_entry(entry)
    assert reason is None
    assert len(parsed.response_cookies) == 1
    assert parsed.response_cookies[0].secure is True


def test_response_cookies_array_used_when_no_header():
    entry = har_entry(
        response_cookies=[
            {"name": "sid", "value": "fake", "secure": True, "httpOnly": True}
        ]
    )
    parsed, _reason = parse_entry(entry)
    assert parsed.response_cookies[0].secure is True
    assert parsed.response_cookies[0].http_only is True


def test_header_names_matched_case_insensitively():
    entry = har_entry(
        headers=[{"name": "authorization", "value": "Bearer FAKE"}],
        response_headers=[{"name": "set-cookie", "value": "sid=fake; Secure"}],
    )
    parsed, _reason = parse_entry(entry)
    assert parsed.response_cookies[0].name == "sid"


def test_method_normalised_to_uppercase():
    parsed, reason = parse_entry(har_entry(method="get"))
    assert reason is None
    assert parsed.method == "GET"


@pytest.mark.parametrize(
    ("raw", "reason"),
    [
        ("not-an-object", "entry_not_object"),
        ({"response": {}}, "missing_request"),
        ({"request": {"url": "https://api.example.invalid/x"}}, "missing_method"),
        ({"request": {"method": "GET"}}, "missing_url"),
        ({"request": {"method": "GET", "url": "/relative/path"}}, "invalid_url"),
        ({"request": {"method": "GET", "url": "https://"}}, "missing_host"),
    ],
)
def test_malformed_entries_produce_one_skip_reason(raw, reason):
    parsed, got = parse_entry(raw)
    assert parsed is None
    assert got == reason


def test_invalid_port_is_missing_host_not_a_crash():
    parsed, reason = parse_entry(
        har_entry(url="https://api.example.invalid:notaport/v1/ping")
    )
    assert parsed is None
    assert reason == "missing_host"


def test_default_port_stripped_nondefault_kept():
    parsed, _ = parse_entry(har_entry(url="https://api.example.invalid:443/v1/ping"))
    assert parsed.host == "api.example.invalid"
    parsed, _ = parse_entry(har_entry(url="https://api.example.invalid:8443/v1/ping"))
    assert parsed.host == "api.example.invalid:8443"


def test_missing_response_still_parses_without_status():
    parsed, reason = parse_entry(har_entry(drop_response=True))
    assert reason is None
    assert parsed.status is None


def test_top_level_list_is_tolerated():
    document = parse_har([har_entry()], source="list.har")
    assert len(document.entries) == 1
    assert document.total_entries == 1


def test_entries_key_without_log_is_tolerated():
    document = parse_har({"entries": [har_entry()]})
    assert len(document.entries) == 1


def test_unrecognised_root_raises():
    with pytest.raises(HarFormatError):
        parse_har({"something": "else"})
    with pytest.raises(HarFormatError):
        parse_har("just a string")


def test_querystring_list_merged_with_url_query():
    entry = har_entry(
        url="https://api.example.invalid/v1/ping?a=1",
        query=[{"name": "b", "value": "2"}],
    )
    parsed, _ = parse_entry(entry)
    names = {name for name, _value in parsed.query_params}
    assert names == {"a", "b"}


def test_skipped_counts_aggregate_without_cascade():
    document = doc_from_entries(
        [
            har_entry(),
            {"request": {"url": "https://api.example.invalid/x"}},
            {"request": {"url": "https://api.example.invalid/y"}},
            "junk",
        ]
    )
    assert len(document.entries) == 1
    assert document.total_entries == 4
    assert document.skipped_reasons == {"missing_method": 2, "entry_not_object": 1}
    assert document.skipped == 3


def test_hyphenated_method_token_parses():
    parsed, reason = parse_entry(har_entry(method="M-SEARCH"))
    assert reason is None
    assert parsed.method == "M-SEARCH"


def test_encoded_slash_stays_inside_one_segment():
    parsed, _ = parse_entry(har_entry(url="https://api.example.invalid/v1/users/%2Fadmin"))
    assert parsed.path == "/v1/users/%2Fadmin"


def test_encoded_newline_cannot_inject_a_line():
    parsed, _ = parse_entry(har_entry(url="https://api.example.invalid/v1/x%0aINJECTED"))
    assert "\n" not in parsed.path
    assert "%0A" in parsed.path


def test_userinfo_recorded_as_booleans_only():
    parsed, _ = parse_entry(
        har_entry(url="https://fakeuser:fakepass99@api.example.invalid/v1/x")
    )
    assert parsed.url_has_userinfo is True
    assert parsed.url_has_password is True
    assert "fakepass99" not in repr(parsed)
    parsed, _ = parse_entry(har_entry(url="https://fakeuser@api.example.invalid/v1/x"))
    assert parsed.url_has_userinfo is True
    assert parsed.url_has_password is False


def test_invalid_utf8_file_is_a_format_error(tmp_path):
    bad = tmp_path / "bad.har"
    bad.write_bytes(b"\xff\xfe{}")
    with pytest.raises(HarFormatError, match="encoding"):
        load_har_file(bad)


def test_deeply_nested_json_file_is_a_format_error(tmp_path):
    bad = tmp_path / "deep.har"
    bad.write_text("[" * 5000 + "]" * 5000, encoding="utf-8")
    with pytest.raises(HarFormatError, match="nested"):
        load_har_file(bad)


def test_crlf_line_endings_parse(tmp_path):
    import json

    good = tmp_path / "crlf.har"
    payload = json.dumps({"log": {"entries": [har_entry()]}})
    good.write_bytes(payload.replace("\n", "\r\n").encode("utf-8"))
    document = load_har_file(good)
    assert len(document.entries) == 1
