import pytest
from conftest import (
    FAKE_BEARER,
    FAKE_JWT,
    bearer_headers,
    doc_from_entries,
    finding_by_id,
    har_entry,
    inventory_from_entries,
)

from har_harvest.findings import (
    is_session_cookie,
    looks_like_secret,
    secret_param_tier,
)
from har_harvest.har import load_har_file
from har_harvest.inventory import build_inventory


@pytest.fixture
def sample_inventory(sample_har):
    return build_inventory([load_har_file(sample_har)])


@pytest.mark.parametrize(
    ("name", "tier"),
    [
        ("access_token", "A"),
        ("refresh_token", "A"),
        ("api_key", "A"),
        ("X-Api-Key", "A"),
        ("client_secret", "A"),
        ("password", "A"),
        ("session_id", "A"),
        ("api_token", "A"),
        ("private_token", "A"),
        ("password_confirmation", "A"),
        ("user_password", "A"),
        ("current_password", "A"),
        ("aws_secret_access_key", "A"),
        ("token", "A"),
        ("csrf_token", "B"),
        ("webhook_secret", "B"),
    ],
)
def test_secret_param_tiers(name, tier):
    assert secret_param_tier(name) == tier


@pytest.mark.parametrize(
    "name",
    [
        "sid",
        "signature",
        "X-Amz-Signature",
        "privatekey",
        "Authorization",
        "apiSecret",
        "api_secret",
        "apisecret",
        "secretapi",
    ],
)
def test_secret_param_tier_a_for_quality_names(name):
    assert secret_param_tier(name) == "A"


@pytest.mark.parametrize(
    "name",
    ["sid", "signature", "X-Amz-Signature", "privatekey", "Authorization", "apiSecret"],
)
def test_quality_token_names_with_long_value_are_high(name):
    value = "Ab3dEf7hIjKlMnOpQrStUvWxYz0123456789"
    inventory = inventory_from_entries(
        [
            har_entry(
                url=f"https://api.example.invalid/v1/x?{name}={value}",
                query=[{"name": name, "value": value}],
            )
        ]
    )
    [finding] = finding_by_id(inventory, "TOKEN_IN_URL")
    assert finding.severity == "HIGH"
    assert finding.evidence["parameter"] == name
    assert value not in str(finding.evidence)


@pytest.mark.parametrize(
    "name",
    [
        "monkey",
        "keyboard",
        "tokenize",
        "keynote",
        "public_key",
        "cache_key",
        "author",
        "password_hint",
        "q",
        "page",
    ],
)
def test_innocent_param_names_not_flagged(name):
    # monkey/keyboard/tokenize would match a naive substring search.
    assert secret_param_tier(name) is None


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("session_id", True),
        ("JSESSIONID", True),
        ("PHPSESSID", True),
        ("auth_token", True),
        ("ASP.NET_SessionId", True),
        ("prefs", False),
        ("csrf_token", False),
        ("mysessionprefs", False),
        ("sessionprefs", False),
    ],
)
def test_session_cookie_detection(name, expected):
    assert is_session_cookie(name) is expected


def test_sample_token_in_url_findings(sample_inventory):
    findings = sample_inventory.findings
    access = [f for f in findings if f.rule_id == "TOKEN_IN_URL" and f.path == "/v1/reports"]
    assert len(access) == 1
    assert access[0].severity == "HIGH"
    assert access[0].evidence["parameter"] == "access_token"
    assert access[0].evidence["value_shapes"] == {"jwt-shaped": 1}
    assert FAKE_JWT not in str(access[0].evidence)

    search = finding_by_id(sample_inventory, "TOKEN_IN_URL", path="/v1/search")
    assert len(search) == 1
    assert search[0].evidence["parameter"] == "token"
    assert search[0].severity == "MEDIUM"


def test_sample_has_no_token_finding_for_monkey_params(sample_inventory):
    flagged = {
        f.evidence.get("parameter")
        for f in sample_inventory.findings
        if f.rule_id == "TOKEN_IN_URL"
    }
    assert "monkey" not in flagged
    assert "keyboard" not in flagged


def test_malformed_entry_contributes_no_token_finding(sample_inventory):
    # The missing-method entry carries access_token=FAKE_TOKEN_THAT_MUST_NOT_LEAK.
    for finding in sample_inventory.findings:
        assert "FAKE_TOKEN_THAT_MUST_NOT_LEAK" not in str(finding.evidence)
    access = [
        f
        for f in sample_inventory.findings
        if f.rule_id == "TOKEN_IN_URL" and f.evidence.get("parameter") == "access_token"
    ]
    assert len(access) == 1
    assert access[0].evidence["occurrences"] == 1


def test_short_tier_b_token_is_low_and_long_is_medium():
    short = inventory_from_entries(
        [
            har_entry(
                url="https://api.example.invalid/v1/x?csrf_token=abc",
                query=[{"name": "csrf_token", "value": "abc"}],
            )
        ]
    )
    [finding] = finding_by_id(short, "TOKEN_IN_URL")
    assert finding.severity == "LOW"

    long_value = "Ab3dEf7hIjKlMnOpQr"
    long_inv = inventory_from_entries(
        [
            har_entry(
                url=f"https://api.example.invalid/v1/x?csrf_token={long_value}",
                query=[{"name": "csrf_token", "value": long_value}],
            )
        ]
    )
    [finding] = finding_by_id(long_inv, "TOKEN_IN_URL")
    assert finding.severity == "MEDIUM"
    assert long_value not in str(finding.evidence)


def test_empty_token_value_not_flagged():
    inventory = inventory_from_entries(
        [
            har_entry(
                url="https://api.example.invalid/v1/x?access_token=",
                query=[{"name": "access_token", "value": ""}],
            )
        ]
    )
    assert finding_by_id(inventory, "TOKEN_IN_URL") == []


def test_cookie_no_secure_session_is_high_other_is_medium():
    session_inv = inventory_from_entries(
        [
            har_entry(
                response_headers=[
                    {"name": "Set-Cookie", "value": "session_id=fake; HttpOnly; SameSite=Lax"}
                ]
            )
        ]
    )
    [finding] = finding_by_id(session_inv, "COOKIE_NO_SECURE")
    assert finding.severity == "HIGH"
    assert finding.evidence["session_like"] is True

    other_inv = inventory_from_entries(
        [
            har_entry(
                response_headers=[{"name": "Set-Cookie", "value": "prefs=dark; Path=/"}]
            )
        ]
    )
    [finding] = finding_by_id(other_inv, "COOKIE_NO_SECURE")
    assert finding.severity == "MEDIUM"
    assert finding.evidence["session_like"] is False


def test_cookie_dedupe_one_finding_with_count():
    entry = har_entry(
        response_headers=[{"name": "Set-Cookie", "value": "session_id=fake; HttpOnly"}]
    )
    inventory = build_inventory([doc_from_entries([entry, entry])])
    findings = finding_by_id(inventory, "COOKIE_NO_SECURE")
    assert len(findings) == 1
    assert findings[0].evidence["occurrences"] == 2


def test_cookie_httponly_and_samesite_rules(sample_inventory):
    login = "/v1/auth/login"
    assert len(finding_by_id(sample_inventory, "COOKIE_NO_SECURE", path=login)) == 1
    assert len(finding_by_id(sample_inventory, "COOKIE_NO_SAMESITE", path=login)) == 1
    # HttpOnly was set on login, so no finding there.
    assert finding_by_id(sample_inventory, "COOKIE_NO_HTTPONLY", path=login) == []
    notes = finding_by_id(sample_inventory, "COOKIE_NO_HTTPONLY", path="/v1/notes")
    assert len(notes) == 1
    assert notes[0].severity == "MEDIUM"
    # auth_token had Secure + SameSite=None, so neither of those rules fires.
    assert finding_by_id(sample_inventory, "COOKIE_NO_SECURE", path="/v1/notes") == []


def test_samesite_none_without_secure():
    inventory = inventory_from_entries(
        [
            har_entry(
                response_headers=[
                    {
                        "name": "Set-Cookie",
                        "value": "session_id=fake; HttpOnly; SameSite=None",
                    }
                ]
            )
        ]
    )
    [finding] = finding_by_id(inventory, "COOKIE_SAMESITE_NONE_NO_SECURE")
    assert finding.severity == "HIGH"
    # The specific pairing replaces the generic missing-Secure finding.
    assert finding_by_id(inventory, "COOKIE_NO_SECURE") == []


def test_fully_flagged_cookie_is_clean():
    inventory = inventory_from_entries(
        [
            har_entry(
                response_headers=[
                    {
                        "name": "Set-Cookie",
                        "value": "session_id=fake; Secure; HttpOnly; SameSite=Lax",
                    }
                ]
            )
        ]
    )
    assert inventory.findings == []


def test_cors_wildcard_credentials_with_auth_is_high():
    inventory = inventory_from_entries(
        [
            har_entry(
                headers=bearer_headers(),
                response_headers=[
                    {"name": "Access-Control-Allow-Origin", "value": "*"},
                    {"name": "Access-Control-Allow-Credentials", "value": "true"},
                ],
            )
        ]
    )
    [finding] = finding_by_id(inventory, "CORS_WILDCARD_CREDENTIALS")
    assert finding.severity == "HIGH"
    assert finding.evidence["request_had_auth_header"] is True


def test_cors_wildcard_credentials_without_auth_is_medium():
    inventory = inventory_from_entries(
        [
            har_entry(
                response_headers=[
                    {"name": "Access-Control-Allow-Origin", "value": "*"},
                    {"name": "Access-Control-Allow-Credentials", "value": "true"},
                ]
            )
        ]
    )
    [finding] = finding_by_id(inventory, "CORS_WILDCARD_CREDENTIALS")
    assert finding.severity == "MEDIUM"


def test_cors_wildcard_without_credentials_is_not_flagged():
    inventory = inventory_from_entries(
        [
            har_entry(
                headers=bearer_headers(),
                response_headers=[{"name": "Access-Control-Allow-Origin", "value": "*"}],
            )
        ]
    )
    assert finding_by_id(inventory, "CORS_WILDCARD_CREDENTIALS") == []


def test_cors_reflected_origin_single_origin_is_medium():
    inventory = inventory_from_entries(
        [
            har_entry(
                headers=[
                    {"name": "Origin", "value": "https://evil.example.invalid"},
                    *bearer_headers(),
                ],
                response_headers=[
                    {
                        "name": "Access-Control-Allow-Origin",
                        "value": "https://evil.example.invalid",
                    },
                    {"name": "Access-Control-Allow-Credentials", "value": "True"},
                ],
            )
        ]
    )
    [finding] = finding_by_id(inventory, "CORS_REFLECTED_ORIGIN_CREDENTIALS")
    # One reflected origin also matches a correct allow-list, so it is a
    # lead to confirm, not proof of reflect-anything behaviour.
    assert finding.severity == "MEDIUM"
    assert finding.evidence["distinct_reflected_origins"] == 1


def test_cors_null_origin_with_credentials():
    inventory = inventory_from_entries(
        [
            har_entry(
                headers=bearer_headers(),
                response_headers=[
                    {"name": "Access-Control-Allow-Origin", "value": "null"},
                    {"name": "Access-Control-Allow-Credentials", "value": "true"},
                ],
            )
        ]
    )
    [finding] = finding_by_id(inventory, "CORS_NULL_ORIGIN_CREDENTIALS")
    assert finding.severity == "MEDIUM"


def test_cors_specific_origin_is_clean():
    inventory = inventory_from_entries(
        [
            har_entry(
                headers=bearer_headers(),
                response_headers=[
                    {
                        "name": "Access-Control-Allow-Origin",
                        "value": "https://app.example.invalid",
                    },
                    {"name": "Access-Control-Allow-Credentials", "value": "true"},
                ],
            )
        ]
    )
    assert inventory.findings == []


def test_plaintext_http_with_bearer_is_high():
    inventory = inventory_from_entries(
        [
            har_entry(
                url="http://api.example.invalid/v1/x",
                headers=bearer_headers(),
            )
        ]
    )
    [finding] = finding_by_id(inventory, "PLAINTEXT_HTTP")
    assert finding.severity == "HIGH"
    assert finding.evidence["with_auth_header"] == 1


def test_plaintext_http_without_auth_is_low():
    inventory = inventory_from_entries(
        [har_entry(url="http://api.example.invalid/v1/x")]
    )
    [finding] = finding_by_id(inventory, "PLAINTEXT_HTTP")
    assert finding.severity == "LOW"


def test_https_with_auth_is_clean():
    inventory = inventory_from_entries([har_entry(headers=bearer_headers())])
    assert inventory.findings == []


def test_auth_inconsistent_is_info(sample_inventory):
    findings = finding_by_id(sample_inventory, "AUTH_INCONSISTENT", path="/v1/users/{userId}")
    assert len(findings) == 1
    assert findings[0].severity == "INFO"
    assert findings[0].evidence["anonymous"] == 1
    assert findings[0].evidence["authenticated"] == 2


def test_consistent_auth_has_no_info_finding():
    inventory = inventory_from_entries(
        [har_entry(headers=bearer_headers()), har_entry(headers=bearer_headers())]
    )
    assert finding_by_id(inventory, "AUTH_INCONSISTENT") == []


def test_clean_fixture_has_zero_findings(clean_har):
    inventory = build_inventory([load_har_file(clean_har)])
    assert inventory.findings == []


def test_token_in_body_is_not_a_url_finding():
    inventory = inventory_from_entries(
        [
            har_entry(
                method="POST",
                url="https://api.example.invalid/v1/login",
                post_data={
                    "mimeType": "application/json",
                    "text": '{"access_token": "' + FAKE_BEARER + '"}',
                },
            )
        ]
    )
    assert finding_by_id(inventory, "TOKEN_IN_URL") == []


def test_long_lowercase_value_counts_as_secret_shaped():
    assert looks_like_secret("abcdefghijklmnopqrstuvwxyzabcdef", "A") is True
    assert looks_like_secret("short", "A") is False


def test_userinfo_password_is_high_and_value_never_emitted():
    inventory = inventory_from_entries(
        [har_entry(url="https://fakeuser:fakepass99@api.example.invalid/v1/x")]
    )
    [finding] = finding_by_id(inventory, "USERINFO_IN_URL")
    assert finding.severity == "HIGH"
    assert finding.evidence["with_password"] == 1
    assert "fakepass99" not in str(finding.evidence)
    assert "fakeuser" not in str(finding.evidence)


def test_userinfo_without_password_is_medium():
    inventory = inventory_from_entries(
        [har_entry(url="https://fakeuser@api.example.invalid/v1/x")]
    )
    [finding] = finding_by_id(inventory, "USERINFO_IN_URL")
    assert finding.severity == "MEDIUM"
    assert finding.evidence["with_password"] == 0


def test_cors_reflected_origin_match_ignores_host_case():
    inventory = inventory_from_entries(
        [
            har_entry(
                headers=[{"name": "Origin", "value": "https://APP.example.invalid"}],
                response_headers=[
                    {
                        "name": "Access-Control-Allow-Origin",
                        "value": "https://app.example.invalid",
                    },
                    {"name": "Access-Control-Allow-Credentials", "value": "true"},
                ],
            )
        ]
    )
    [finding] = finding_by_id(inventory, "CORS_REFLECTED_ORIGIN_CREDENTIALS")
    assert finding.severity == "MEDIUM"


def test_plaintext_ws_with_bearer_is_high():
    inventory = inventory_from_entries(
        [
            har_entry(
                url="ws://api.example.invalid/v1/socket",
                headers=bearer_headers(),
            )
        ]
    )
    [finding] = finding_by_id(inventory, "PLAINTEXT_HTTP")
    assert finding.severity == "HIGH"
    assert finding.evidence["with_auth_header"] == 1
