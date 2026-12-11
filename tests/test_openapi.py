import json

import pytest
from conftest import (
    PLANTED_SECRETS,
    bearer_headers,
    har_entry,
    inventory_from_entries,
)

from har_harvest.har import load_har_file
from har_harvest.inventory import build_inventory
from har_harvest.openapi import build_openapi


@pytest.fixture
def sample_inventory(sample_har):
    return build_inventory([load_har_file(sample_har)])


@pytest.fixture
def spec(sample_inventory):
    return build_openapi(sample_inventory)


def _walk_keys(node):
    if isinstance(node, dict):
        for key, value in node.items():
            yield key
            yield from _walk_keys(value)
    elif isinstance(node, list):
        for item in node:
            yield from _walk_keys(item)


def test_spec_is_openapi_3(spec):
    assert spec["openapi"].startswith("3.0.")
    assert spec["info"]["title"] == "HAR-derived API inventory"
    assert {s["url"] for s in spec["servers"]} == {
        "https://api.example.invalid",
        "http://api.example.invalid",
        "https://cdn.example.invalid",
    }


def test_paths_templated_with_named_params(spec):
    assert "/v1/users/{userId}" in spec["paths"]
    assert "/v1/users/{userId}/orders/{orderId}" in spec["paths"]
    assert "/v1/files/{fileId}.json" in spec["paths"]
    users = spec["paths"]["/v1/users/{userId}"]["get"]
    path_params = [p for p in users["parameters"] if p["in"] == "path"]
    assert path_params == [
        {
            "name": "userId",
            "in": "path",
            "required": True,
            "schema": {"type": "string"},
        }
    ]


def test_numeric_only_path_param_is_integer():
    inventory = inventory_from_entries(
        [har_entry(url="https://api.example.invalid/v1/users/42")]
    )
    spec = build_openapi(inventory)
    params = spec["paths"]["/v1/users/{userId}"]["get"]["parameters"]
    assert params[0]["schema"] == {"type": "integer"}


def test_uuid_only_path_param_has_uuid_format():
    inventory = inventory_from_entries(
        [
            har_entry(
                url="https://api.example.invalid/v1/users/3fa9c1e2-1234-4abc-9def-0123456789ab"
            )
        ]
    )
    spec = build_openapi(inventory)
    params = spec["paths"]["/v1/users/{userId}"]["get"]["parameters"]
    assert params[0]["schema"] == {"type": "string", "format": "uuid"}


def test_mixed_numeric_uuid_param_falls_back_to_string(spec):
    users = spec["paths"]["/v1/users/{userId}"]["get"]
    param = users["parameters"][0]
    assert param["schema"] == {"type": "string"}


def test_observed_status_codes_become_responses(spec):
    users = spec["paths"]["/v1/users/{userId}"]["get"]
    assert set(users["responses"]) == {"200", "404"}
    old = spec["paths"]["/v1/old-profile"]["get"]
    assert set(old["responses"]) == {"301"}


def test_security_schemes_inferred(spec):
    schemes = spec["components"]["securitySchemes"]
    assert schemes["bearerAuth"] == {"type": "http", "scheme": "bearer"}
    assert schemes["basicAuth"] == {"type": "http", "scheme": "basic"}
    assert schemes["apiKeyAuth"] == {"type": "apiKey", "in": "header", "name": "X-Api-Key"}
    assert schemes["cookieAuth"] == {
        "type": "apiKey",
        "in": "cookie",
        "name": "session_id",
    }


def test_per_operation_security(spec):
    users = spec["paths"]["/v1/users/{userId}"]["get"]
    # Seen with bearer and anonymously: bearer required-or-optional marker.
    assert users["security"] == [{"bearerAuth": []}, {}]
    items = spec["paths"]["/v1/items/{itemId}"]["get"]
    assert items["security"] == [{"basicAuth": []}]
    notes = spec["paths"]["/v1/notes"]["post"]
    assert notes["security"] == [{"apiKeyAuth": []}]
    profile = spec["paths"]["/v1/profile"]["get"]
    assert profile["security"] == [{"cookieAuth": []}]
    login = spec["paths"]["/v1/auth/login"]["post"]
    assert login["security"] == []


def test_query_and_header_params(spec):
    notes = spec["paths"]["/v1/notes"]["post"]
    header_params = {p["name"] for p in notes["parameters"] if p["in"] == "header"}
    assert "X-Tenant-Id" in header_params
    search = spec["paths"]["/v1/search"]["get"]
    query = {p["name"]: p for p in search["parameters"] if p["in"] == "query"}
    assert query["q"]["required"] is True
    assert query["token"]["required"] is False
    assert query["token"]["schema"] == {"type": "string"}


def test_request_body_schema_from_observed_fields(spec):
    users = spec["paths"]["/v1/users"]["post"]
    body = users["requestBody"]
    assert body["required"] is True
    schema = body["content"]["application/json"]["schema"]
    assert set(schema["properties"]) == {"name", "role", "password"}
    assert set(schema["required"]) == {"name", "role", "password"}
    notes = spec["paths"]["/v1/notes"]["post"]
    note_schema = notes["requestBody"]["content"]["application/json"]["schema"]
    assert note_schema["properties"]["pinned"] == {"type": "boolean"}


def test_no_example_keys_anywhere(spec):
    keys = set(_walk_keys(spec))
    assert "example" not in keys
    assert "examples" not in keys


def test_no_secret_values_in_spec(spec):
    rendered = json.dumps(spec)
    for secret in PLANTED_SECRETS:
        assert secret not in rendered


def test_operation_ids_unique(spec):
    ids = [
        op["operationId"]
        for path_item in spec["paths"].values()
        for op in path_item.values()
    ]
    assert len(ids) == len(set(ids))


def test_missing_response_gets_default(spec):
    inventory = inventory_from_entries([har_entry(drop_response=True)])
    built = build_openapi(inventory)
    assert "default" in built["paths"]["/v1/ping"]["get"]["responses"]


def test_same_path_on_two_hosts_merges_with_note():
    inventory = inventory_from_entries(
        [
            har_entry(
                url="https://api.example.invalid/v1/ping",
                headers=bearer_headers(),
            ),
            har_entry(
                url="https://other.example.invalid/v1/ping",
                headers=bearer_headers(),
            ),
        ]
    )
    built = build_openapi(inventory)
    assert list(built["paths"]) == ["/v1/ping"]
    description = built["paths"]["/v1/ping"]["get"]["description"]
    assert "other.example.invalid" in description
    urls = {s["url"] for s in built["servers"]}
    assert urls == {
        "https://api.example.invalid",
        "https://other.example.invalid",
    }


def test_spec_json_serialisable(spec):
    json.dumps(spec)


def test_out_of_range_status_becomes_default_response():
    inventory = inventory_from_entries(
        [har_entry(url="https://api.example.invalid/v1/x", status=0)]
    )
    built = build_openapi(inventory)
    assert set(built["paths"]["/v1/x"]["get"]["responses"]) == {"default"}


def test_nonstandard_method_stays_out_of_paths():
    inventory = inventory_from_entries(
        [har_entry(method="M-SEARCH", url="https://api.example.invalid/v1/x")]
    )
    assert len(inventory.operations) == 1
    built = build_openapi(inventory)
    assert built["paths"] == {}


def test_distinct_session_cookies_get_distinct_schemes():
    inventory = inventory_from_entries(
        [
            har_entry(
                url="https://api.example.invalid/v1/a",
                headers=[{"name": "Cookie", "value": "JSESSIONID=fakeone"}],
            ),
            har_entry(
                url="https://api.example.invalid/v1/b",
                headers=[{"name": "Cookie", "value": "session_id=faketwo"}],
            ),
        ]
    )
    built = build_openapi(inventory)
    schemes = built["components"]["securitySchemes"]
    names = {scheme["name"] for scheme in schemes.values() if scheme["type"] == "apiKey"}
    assert names == {"JSESSIONID", "session_id"}
    path_a = built["paths"]["/v1/a"]["get"]["security"][0]
    assert schemes[next(iter(path_a))]["name"] == "JSESSIONID"
    path_b = built["paths"]["/v1/b"]["get"]["security"][0]
    assert schemes[next(iter(path_b))]["name"] == "session_id"
