"""Property tests for untrusted HAR input.

Every entry point here either returns a result or raises the error type
the CLI already handles: HarFormatError for documents and files, plain
ValueError for scope entries. Anything else leaking out is a bug.
"""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
from pathlib import Path

from conftest import har_entry
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from har_harvest.cli import main
from har_harvest.har import (
    HarFormatError,
    load_har_file,
    parse_entry,
    parse_har,
    parse_set_cookie,
    split_set_cookie,
)
from har_harvest.inventory import build_inventory
from har_harvest.openapi import build_openapi
from har_harvest.output import (
    format_csv,
    format_json,
    format_markdown,
    format_sarif,
    json_payload,
    render_human,
)
from har_harvest.scope import Scope, extract_host
from har_harvest.templating import templatize_paths

_json_scalar = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(min_value=-1_000_000, max_value=1_000_000),
    st.floats(allow_nan=True, allow_infinity=True),
    st.text(max_size=40),
)
_json_value = st.recursive(
    _json_scalar,
    lambda children: st.one_of(
        st.lists(children, max_size=5),
        st.dictionaries(st.text(max_size=20), children, max_size=5),
    ),
    max_leaves=25,
)

_REQUEST_FIELDS = ("method", "url", "headers", "queryString", "cookies", "postData")
_RESPONSE_FIELDS = {
    "status": "status",
    "response_headers": "headers",
    "response_cookies": "cookies",
    "response_content": "content",
}
_MUTATED_FIELDS = _REQUEST_FIELDS + tuple(_RESPONSE_FIELDS) + ("started",)


def _entry_with(field, value):
    entry = har_entry()
    if field in _REQUEST_FIELDS:
        entry["request"][field] = value
    elif field in _RESPONSE_FIELDS:
        entry["response"][_RESPONSE_FIELDS[field]] = value
    else:
        entry["startedDateTime"] = value
    return entry


def _run_cli(argv):
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


def _renders(inventory):
    operation_dicts = inventory.operation_dicts()
    inputs = [
        {
            "file": "fuzz.har",
            "entries": inventory.totals["entries"],
            "parsed": inventory.totals["parsed"],
            "skipped": inventory.totals["skipped"],
            "filtered": 0,
        }
    ]
    return [
        render_human(
            operation_dicts,
            inventory.findings,
            totals=inventory.totals,
            hosts=inventory.hosts,
            skipped_reasons=inventory.skipped_reasons,
            inputs=inputs,
        ),
        format_json(
            json_payload(
                operation_dicts,
                inventory.findings,
                totals=inventory.totals,
                hosts=inventory.hosts,
                skipped_reasons=inventory.skipped_reasons,
                inputs=inputs,
                version="0.1.0",
            )
        ),
        format_markdown(
            operation_dicts,
            inventory.findings,
            totals=inventory.totals,
            skipped_reasons=inventory.skipped_reasons,
            inputs=inputs,
        ),
        format_csv(operation_dicts),
        format_json(build_openapi(inventory)),
        format_sarif(inventory.findings, version="0.1.0"),
    ]


def _assert_utf8(text):
    text.encode("utf-8")


@given(value=_json_value)
@settings(
    max_examples=150,
    deadline=None,
    derandomize=True,
    suppress_health_check=[HealthCheck.too_slow],
)
def test_parse_har_arbitrary_json_only_raises_format_error(value):
    try:
        document = parse_har(value)
    except HarFormatError:
        return
    assert len(document.entries) + document.skipped == document.total_entries
    _assert_utf8(repr(document.entries))


@given(field=st.sampled_from(_MUTATED_FIELDS), value=_json_value)
@settings(
    max_examples=150,
    deadline=None,
    derandomize=True,
    suppress_health_check=[HealthCheck.too_slow],
)
def test_parse_entry_with_mutated_fields_never_raises(field, value):
    entry, reason = parse_entry(_entry_with(field, value))
    if entry is None:
        assert isinstance(reason, str) and reason
    else:
        assert reason is None
        _assert_utf8(repr(entry))


@given(data=st.binary(max_size=512))
@settings(
    max_examples=150,
    deadline=None,
    derandomize=True,
    suppress_health_check=[HealthCheck.too_slow],
)
def test_load_har_file_arbitrary_bytes(data):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "in.har"
        path.write_bytes(data)
        try:
            document = load_har_file(path)
        except (HarFormatError, OSError):
            return
        assert len(document.entries) + document.skipped == document.total_entries


@given(depth=st.integers(min_value=600, max_value=5000))
@settings(
    max_examples=150,
    deadline=None,
    derandomize=True,
    suppress_health_check=[HealthCheck.too_slow],
)
def test_load_har_file_deep_nesting_is_format_error(depth):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "deep.har"
        path.write_text("[" * depth + "]" * depth, encoding="utf-8")
        try:
            load_har_file(path)
        except HarFormatError:
            return
        raise AssertionError("document nested past the limit was accepted")


@given(data=st.binary(max_size=256))
@settings(
    max_examples=150,
    deadline=None,
    derandomize=True,
    suppress_health_check=[HealthCheck.too_slow],
)
def test_cli_arbitrary_bytes_no_traceback(data):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "in.har"
        path.write_bytes(data)
        code, out, err = _run_cli([str(path), "--json"])
        assert code in (0, 1, 2)
        assert "Traceback" not in out
        assert "Traceback" not in err
        if code == 2:
            assert out == ""
            assert err.startswith("error:")
        else:
            # Bytes that form a valid HAR (for example ``[]``) may exit
            # 0 or 1, but only with a real JSON inventory on stdout.
            assert err == ""
            payload = json.loads(out)
            assert payload["tool"] == "har-harvest"
            assert set(payload) >= {"operations", "findings", "totals"}
            assert payload["totals"]["operations"] == len(payload["operations"])
            assert payload["totals"]["findings"] == len(payload["findings"])


@given(value=_json_value)
@settings(
    max_examples=150,
    deadline=None,
    derandomize=True,
    suppress_health_check=[HealthCheck.too_slow],
)
def test_cli_non_har_json_exits_2(value):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "in.har"
        path.write_text(json.dumps({"other": value}), encoding="utf-8")
        code, out, err = _run_cli([str(path)])
        assert code == 2
        assert out == ""
        assert err.startswith("error:")
        assert "Traceback" not in err


_urlish = st.builds(
    lambda scheme, inner, rest: f"{scheme}://[{inner}/{rest}",
    st.sampled_from(["http", "https", "ws"]),
    st.text(max_size=20),
    st.text(max_size=10),
)


@given(
    entries=st.lists(st.one_of(st.text(max_size=40), _urlish), max_size=5),
    target=st.one_of(st.text(max_size=60), _urlish),
)
@settings(
    max_examples=150,
    deadline=None,
    derandomize=True,
    suppress_health_check=[HealthCheck.too_slow],
)
def test_scope_arbitrary_entries_and_target(entries, target):
    try:
        scope = Scope(entries)
    except ValueError as exc:
        assert not isinstance(exc, UnicodeDecodeError)
        return
    result = scope.is_in_scope(target)
    assert isinstance(result, bool)
    assert isinstance(extract_host(target), str)
    assert scope.filter_in_scope([target]) == ([target] if result else [])


@given(lines=st.lists(st.text(max_size=80), max_size=6))
@settings(
    max_examples=150,
    deadline=None,
    derandomize=True,
    suppress_health_check=[HealthCheck.too_slow],
)
def test_scope_from_lines_arbitrary(lines):
    try:
        scope = Scope.from_lines(lines)
    except ValueError as exc:
        assert not isinstance(exc, UnicodeDecodeError)
        return
    assert isinstance(scope.is_in_scope("api.example.invalid"), bool)


@given(data=st.binary(max_size=256))
@settings(
    max_examples=150,
    deadline=None,
    derandomize=True,
    suppress_health_check=[HealthCheck.too_slow],
)
def test_scope_from_file_arbitrary_bytes(data):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "scope.txt"
        path.write_bytes(data)
        try:
            scope = Scope.from_file(path)
        except ValueError as exc:
            assert not isinstance(exc, UnicodeDecodeError)
            return
        except OSError:
            return
        assert isinstance(scope.is_in_scope("api.example.invalid"), bool)


@given(
    host_arg=st.builds(
        lambda head, tail: head + tail,
        st.sampled_from(
            [
                "http://[invalid/x",
                "http://[invalid/123",
                "api.example.invalid",
                "*.example.invalid",
                "192.0.2.0/24",
                "*",
                "a b",
            ]
        ),
        st.text(alphabet="abcXYZ019._/*[]:@ ", max_size=20),
    )
)
@settings(
    max_examples=150,
    deadline=None,
    derandomize=True,
    suppress_health_check=[HealthCheck.too_slow],
)
def test_cli_arbitrary_host_arg_no_traceback(host_arg):
    # Scope() raises plain ValueError for invalid entries; the CLI is the
    # documented catcher, so an invalid arg must exit 2, never traceback.
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "in.har"
        path.write_text('{"log": {"entries": []}}', encoding="utf-8")
        code, out, err = _run_cli([str(path), "--host", host_arg])
        assert code in (0, 2)
        assert "Traceback" not in out
        assert "Traceback" not in err
        if code == 2:
            assert out == ""
            assert err.startswith("error:")
        else:
            assert err == ""
            assert "Verdict: no findings" in out


@given(field=st.sampled_from(_MUTATED_FIELDS), value=_json_value)
@settings(
    max_examples=150,
    deadline=None,
    derandomize=True,
    suppress_health_check=[HealthCheck.too_slow],
)
def test_inventory_and_renders_from_mutated_entry(field, value):
    document = parse_har({"log": {"entries": [_entry_with(field, value), har_entry()]}})
    inventory = build_inventory([document])
    for text in _renders(inventory):
        _assert_utf8(text)


@given(
    text_body=st.one_of(
        st.text(max_size=300),
        _json_value.map(lambda value: json.dumps(value)),
    )
)
@settings(
    max_examples=150,
    deadline=None,
    derandomize=True,
    suppress_health_check=[HealthCheck.too_slow],
)
def test_json_body_arbitrary_text_never_crashes(text_body):
    entry = har_entry(
        method="POST",
        url="https://api.example.invalid/v1/body",
        post_data={"mimeType": "application/json", "text": text_body},
    )
    inventory = build_inventory([parse_har({"log": {"entries": [entry]}})])
    op = inventory.operations[0]
    assert set(op.body_kinds) <= {"json", "unparseable"}
    agg = op.body_by_mime.get("application/json")
    if agg is not None:
        _assert_utf8(json.dumps(agg.to_schema(), ensure_ascii=False))


@given(depth=st.integers(min_value=600, max_value=5000))
@settings(
    max_examples=150,
    deadline=None,
    derandomize=True,
    suppress_health_check=[HealthCheck.too_slow],
)
def test_json_body_deep_nesting_is_unparseable(depth):
    entry = har_entry(
        method="POST",
        url="https://api.example.invalid/v1/body",
        post_data={
            "mimeType": "application/json",
            "text": "[" * depth + "]" * depth,
        },
    )
    inventory = build_inventory([parse_har({"log": {"entries": [entry]}})])
    assert dict(inventory.operations[0].body_kinds) == {"unparseable": 1}


_TOKEN_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"


@given(suffix=st.text(alphabet=_TOKEN_ALPHABET, min_size=8, max_size=32))
@settings(
    max_examples=150,
    deadline=None,
    derandomize=True,
    suppress_health_check=[HealthCheck.too_slow],
)
def test_secret_values_never_appear_in_any_output(suffix):
    # The prefix keeps the whole value distinct from fixed output words,
    # so a plain substring check cannot pass by coincidence.
    token = "QqZzSecret9x" + suffix
    entry = har_entry(
        method="POST",
        url=f"https://api.example.invalid/v1/x?access_token={token}",
        headers=[
            {"name": "Authorization", "value": f"Bearer {token}"},
            {"name": "Cookie", "value": f"session_id={token}"},
        ],
        query=[{"name": "access_token", "value": token}],
        cookies=[{"name": "session_id", "value": token}],
        post_data={
            "mimeType": "application/json",
            "text": json.dumps({"password": token}),
        },
        response_headers=[
            {"name": "Set-Cookie", "value": f"session_id={token}; Path=/"}
        ],
    )
    inventory = build_inventory([parse_har({"log": {"entries": [entry]}})])
    for text in _renders(inventory):
        assert token not in text


_PATHS = st.sampled_from(
    ["/v1/ping", "/v1/users/42", "/v1/search", "/v1/posts/hello-world"]
)
_VARIED_HOSTS = [
    "api.example.invalid",
    "a.example.invalid:8443",
    "localhost:8080",
    "127.0.0.1:8000",
    "[::1]:9000",
    "192.0.2.10",
]
_VARIED_METHODS = [
    "GET",
    "POST",
    "PUT",
    "DELETE",
    "PATCH",
    "HEAD",
    "OPTIONS",
    "TRACE",
    "M-SEARCH",
    "PURGE",
    "+GET",
]
_VARIED_SCHEMES = ["https", "http", "ws"]
_VARIED_PATHS = [
    "/v1/ping",
    "/v1/users/42",
    "/v1/users/42/orders/9",
    "/v1/a%7Bb%7D",
    "/",
]
_STANDARD_METHODS = {"get", "put", "post", "delete", "options", "head", "patch", "trace"}
_segment = st.text(
    alphabet="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_",
    min_size=1,
    max_size=12,
)


@given(
    method=st.sampled_from(_VARIED_METHODS),
    scheme=st.sampled_from(_VARIED_SCHEMES),
    host=st.sampled_from(_VARIED_HOSTS),
    path=_PATHS,
    include_token=st.booleans(),
    include_auth=st.booleans(),
    secure_cookie=st.booleans(),
)
@settings(
    max_examples=150,
    deadline=None,
    derandomize=True,
    suppress_health_check=[HealthCheck.too_slow],
)
def test_compare_against_itself_has_no_diff(
    method, scheme, host, path, include_token, include_auth, secure_cookie
):
    token = "FAKESELFCOMPARETOKEN1234567890"
    url = f"{scheme}://{host}" + path
    if include_token:
        url += f"?access_token={token}"
    headers = (
        [{"name": "Authorization", "value": f"Bearer {token}"}] if include_auth else []
    )
    cookie_attrs = "Secure; HttpOnly; SameSite=Lax" if secure_cookie else "Path=/"
    entry = har_entry(
        method=method,
        url=url,
        headers=headers,
        response_headers=[
            {"name": "Set-Cookie", "value": f"session_id=fake; {cookie_attrs}"}
        ],
    )
    with tempfile.TemporaryDirectory() as tmp:
        har_path = Path(tmp) / "self.har"
        payload = {"log": {"version": "1.2", "entries": [entry]}}
        har_path.write_text(json.dumps(payload), encoding="utf-8")
        code, out, err = _run_cli([str(har_path), "--compare", str(har_path), "--json"])
        assert code in (0, 1)
        assert "Traceback" not in err
        if include_token:
            assert token not in out
        result = json.loads(out)
        diff = result["diff"]
        assert diff["added"] == []
        assert diff["removed"] == []
        assert diff["unchanged"] == len(result["operations"])
        findings_diff = diff["findings"]
        assert findings_diff["added"] == []
        assert findings_diff["resolved"] == []
        assert findings_diff["escalated"] == []
        assert findings_diff["persisting"] == len(result["findings"])


@given(
    specs=st.lists(
        st.tuples(
            st.sampled_from(_VARIED_SCHEMES),
            st.sampled_from(_VARIED_HOSTS),
            st.sampled_from(_VARIED_METHODS),
            st.sampled_from(_VARIED_PATHS),
            st.sampled_from([200, 404, 500, 999]),
            st.booleans(),
            st.booleans(),
        ),
        min_size=1,
        max_size=4,
    )
)
@settings(
    max_examples=150,
    deadline=None,
    derandomize=True,
    suppress_health_check=[HealthCheck.too_slow],
)
def test_varied_valid_entries_render_and_keep_identity(specs):
    token = "FAKEVARIEDTOKEN1234567890"
    entries = []
    for scheme, host, method, path, status, include_token, include_body in specs:
        url = f"{scheme}://{host}{path}"
        if include_token:
            url += f"?access_token={token}"
        entries.append(
            har_entry(
                url=url,
                method=method,
                status=status,
                post_data=(
                    {
                        "mimeType": "application/json",
                        "text": json.dumps({"note": "x", "count": 1}),
                    }
                    if include_body
                    else None
                ),
            )
        )
    document = parse_har({"log": {"entries": entries}})
    assert document.skipped == 0
    assert len(document.entries) == len(entries)
    inventory = build_inventory([document])
    operations = inventory.operation_dicts()
    assert inventory.totals["parsed"] == len(entries)
    assert sum(op["count"] for op in operations) == len(entries)
    assert {op["host"] for op in operations} <= set(_VARIED_HOSTS)
    assert {op["method"] for op in operations} <= {
        method.upper() for method in _VARIED_METHODS
    }
    for text in _renders(inventory):
        _assert_utf8(text)
        if any(spec[5] for spec in specs):
            assert token not in text
    spec = build_openapi(inventory)
    for url in (server["url"] for server in spec["servers"]):
        url_scheme, _, url_host = url.partition("://")
        assert url_scheme in _VARIED_SCHEMES
        assert url_host in _VARIED_HOSTS
    for item in spec["paths"].values():
        assert set(item) <= _STANDARD_METHODS


@given(
    paths=st.lists(
        st.lists(_segment, min_size=1, max_size=4).map(
            lambda parts: "/" + "/".join(parts)
        ),
        max_size=8,
    )
)
@settings(
    max_examples=150,
    deadline=None,
    derandomize=True,
    suppress_health_check=[HealthCheck.too_slow],
)
def test_templating_does_not_depend_on_input_order(paths):
    forward = templatize_paths(paths)
    backward = templatize_paths(list(reversed(paths)))
    assert forward == backward
    assert set(forward) == set(paths)
    for templated in forward.values():
        assert templated.template.startswith("/")
        _assert_utf8(templated.template)


@given(value=st.text(max_size=200))
@settings(
    max_examples=150,
    deadline=None,
    derandomize=True,
    suppress_health_check=[HealthCheck.too_slow],
)
def test_cookie_helpers_arbitrary_text(value):
    for piece in split_set_cookie(value):
        assert isinstance(piece, str)
        record = parse_set_cookie(piece)
        if record is not None:
            _assert_utf8(record.name)
