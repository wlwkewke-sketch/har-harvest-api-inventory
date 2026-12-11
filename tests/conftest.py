"""Make the src/ layout importable even without an editable install."""

import copy
import sys
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parent.parent / "src"
if SRC.is_dir() and str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

FIXTURES = Path(__file__).resolve().parent / "fixtures"

FAKE_BEARER = "FAKE_BEARER_TOKEN_FOR_TESTS_0123456789abcdef"
FAKE_JWT = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJmYWtlLXVzZXIifQ.fake-signature-for-tests"

# Every planted secret value from the fixtures. None of these strings may
# appear in any output the tool produces.
PLANTED_SECRETS = [
    FAKE_BEARER,
    FAKE_JWT,
    "FAKE_SESSION_VALUE_FOR_TESTS_001",
    "FAKE_PASSWORD_VALUE_FOR_TESTS",
    "FAKE_LOGIN_PASSWORD_FOR_TESTS",
    "FAKE_API_KEY_FOR_TESTS_1234567890",
    "FAKE_AUTH_COOKIE_VALUE_FOR_TESTS",
    "FAKE_TOKEN_THAT_MUST_NOT_LEAK",
    "ZmFrZTpzZWNyZXQ=",
    "tenant-fake-001",
    "FAKE_INVENTED_NAME",
    "FAKE_NOTE_TITLE",
    "FAKE_CLEAN_SESSION_FOR_TESTS",
    "FAKE_CLEAN_TOKEN_FOR_TESTS_0123456789",
]


@pytest.fixture
def sample_har() -> Path:
    return FIXTURES / "sample.har"


@pytest.fixture
def clean_har() -> Path:
    return FIXTURES / "clean.har"


@pytest.fixture
def second_har() -> Path:
    return FIXTURES / "second.har"


@pytest.fixture
def example_har() -> Path:
    return FIXTURES / "example.har"


def har_entry(
    url: str = "https://api.example.invalid/v1/ping",
    *,
    method: str = "GET",
    headers: list[dict] | None = None,
    response_headers: list[dict] | None = None,
    status: int = 200,
    query: list[dict] | None = None,
    cookies: list[dict] | None = None,
    response_cookies: list[dict] | None = None,
    post_data: dict | None = None,
    response_mime: str = "application/json",
    started: str = "2026-01-01T12:00:00Z",
    drop_response: bool = False,
) -> dict:
    """Build one synthetic HAR entry dict."""
    request: dict = {
        "method": method,
        "url": url,
        "headers": headers or [],
        "queryString": query or [],
        "cookies": cookies or [],
    }
    if post_data is not None:
        request["postData"] = post_data
    entry: dict = {"startedDateTime": started, "request": request}
    if not drop_response:
        entry["response"] = {
            "status": status,
            "headers": response_headers or [],
            "cookies": response_cookies or [],
            "content": {"mimeType": response_mime, "text": "{}"},
        }
    return entry


def bearer_headers(value: str = FAKE_BEARER) -> list[dict]:
    return [{"name": "Authorization", "value": f"Bearer {value}"}]


def doc_from_entries(entries: list[dict], source: str = "synthetic.har"):
    from har_harvest.har import parse_har

    return parse_har({"log": {"version": "1.2", "entries": copy.deepcopy(entries)}}, source=source)


def inventory_from_entries(entries: list[dict]):
    from har_harvest.inventory import build_inventory

    return build_inventory([doc_from_entries(entries)])


def find_op(inventory, method: str, path: str):
    matches = [
        op for op in inventory.operations if op.method == method and op.path == path
    ]
    assert len(matches) == 1, f"expected one {method} {path}, got {len(matches)}"
    return matches[0]


def finding_by_id(inventory, rule_id: str, *, path: str | None = None):
    matches = [
        f
        for f in inventory.findings
        if f.rule_id == rule_id and (path is None or f.path == path)
    ]
    return matches
