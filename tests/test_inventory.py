import pytest
from conftest import bearer_headers, doc_from_entries, find_op, har_entry

from har_harvest.har import load_har_file
from har_harvest.inventory import build_inventory


@pytest.fixture
def sample_inventory(sample_har):
    return build_inventory([load_har_file(sample_har)])


def test_sample_totals(sample_inventory):
    assert sample_inventory.totals["entries"] == 24
    assert sample_inventory.totals["parsed"] == 22
    assert sample_inventory.totals["skipped"] == 2
    assert sample_inventory.skipped_reasons == {
        "missing_method": 1,
        "missing_request": 1,
    }


def test_numeric_and_uuid_ids_dedupe_into_one_operation(sample_inventory):
    op = find_op(sample_inventory, "GET", "/v1/users/{userId}")
    assert op.count == 3
    assert len(op.concrete_paths) == 3
    assert dict(op.statuses) == {200: 2, 404: 1}
    assert op.auth["bearer"] == 2
    assert op.auth["none"] == 1


def test_nested_ids_dedupe(sample_inventory):
    op = find_op(sample_inventory, "GET", "/v1/users/{userId}/orders/{orderId}")
    assert op.count == 2
    assert set(op.path_params) == {"userId", "orderId"}


def test_slug_posts_dedupe(sample_inventory):
    op = find_op(sample_inventory, "GET", "/v1/posts/{postId}")
    assert op.count == 3
    assert dict(op.path_params["postId"]) == {"slug": 3}


def test_files_with_extension_dedupe(sample_inventory):
    op = find_op(sample_inventory, "GET", "/v1/files/{fileId}.json")
    assert op.count == 2


def test_long_hex_item_is_templated(sample_inventory):
    op = find_op(sample_inventory, "GET", "/v1/items/{itemId}")
    assert op.count == 1
    assert dict(op.path_params["itemId"]) == {"hex": 1}


def test_query_param_types_and_required(sample_inventory):
    op = find_op(sample_inventory, "GET", "/v1/search")
    by_name = {p["name"]: p for p in op.to_dict()["query_parameters"]}
    assert by_name["q"]["required"] is True
    assert by_name["q"]["type"] == "string"
    assert by_name["token"]["required"] is False
    users = find_op(sample_inventory, "GET", "/v1/users/{userId}")
    verbose = users.to_dict()["query_parameters"][0]
    assert verbose["name"] == "verbose"
    assert verbose["type"] == "boolean"


def test_query_value_kept_out_of_operation_dict(sample_inventory):
    op = find_op(sample_inventory, "GET", "/v1/search")
    rendered = str(op.to_dict())
    assert "widget" not in rendered
    assert "gadget" not in rendered


def test_json_body_schema_names_and_types_only(sample_inventory):
    op = find_op(sample_inventory, "POST", "/v1/users")
    schema = op.body_by_mime["application/json"].to_schema()
    assert schema["type"] == "object"
    assert schema["properties"]["name"] == {"type": "string"}
    assert schema["properties"]["role"] == {"type": "string"}
    assert set(schema["required"]) == {"name", "role", "password"}


def test_json_body_boolean_field_type(sample_inventory):
    op = find_op(sample_inventory, "POST", "/v1/notes")
    schema = op.body_by_mime["application/json"].to_schema()
    assert schema["properties"]["pinned"] == {"type": "boolean"}


def test_form_body_fields_inferred():
    entry = har_entry(
        method="POST",
        url="https://api.example.invalid/v1/form",
        post_data={
            "mimeType": "application/x-www-form-urlencoded",
            "text": "count=3&label=hello&count=3",
        },
    )
    inventory = build_inventory([doc_from_entries([entry])])
    op = find_op(inventory, "POST", "/v1/form")
    schema = op.body_by_mime["application/x-www-form-urlencoded"].to_schema()
    assert schema["properties"]["count"] == {"type": "integer"}
    assert schema["properties"]["label"] == {"type": "string"}
    assert "hello" not in str(op.to_dict())
    assert "hello" not in str(schema)


def test_multipart_params_names_only():
    entry = har_entry(
        method="POST",
        url="https://api.example.invalid/v1/upload",
        post_data={
            "mimeType": "multipart/form-data",
            "params": [
                {"name": "title", "value": "FAKE_UPLOAD_TITLE"},
                {"name": "attachment", "fileName": "fake.txt"},
            ],
        },
    )
    inventory = build_inventory([doc_from_entries([entry])])
    op = find_op(inventory, "POST", "/v1/upload")
    schema = op.body_by_mime["multipart/form-data"].to_schema()
    assert set(schema["properties"]) == {"title", "attachment"}
    assert "FAKE_UPLOAD_TITLE" not in str(schema)


def test_oversized_body_is_not_parsed(monkeypatch):
    import har_harvest.inventory as inventory_module

    monkeypatch.setattr(inventory_module, "MAX_BODY_PARSE_CHARS", 10)
    entry = har_entry(
        method="POST",
        url="https://api.example.invalid/v1/big",
        post_data={
            "mimeType": "application/json",
            "text": '{"field": "this body is definitely longer than ten chars"}',
        },
    )
    inventory = build_inventory([doc_from_entries([entry])])
    op = find_op(inventory, "POST", "/v1/big")
    assert op.body_kinds["too_large_to_parse"] == 1


def test_unparseable_json_body_counted_not_crashing():
    entry = har_entry(
        method="POST",
        url="https://api.example.invalid/v1/broken",
        post_data={"mimeType": "application/json", "text": "{not json"},
    )
    inventory = build_inventory([doc_from_entries([entry])])
    op = find_op(inventory, "POST", "/v1/broken")
    assert op.body_kinds["unparseable"] == 1


def test_auth_classification_variants():
    from har_harvest.har import parse_entry
    from har_harvest.inventory import classify_auth

    cases = [
        (bearer_headers(), "bearer"),
        ([{"name": "Authorization", "value": "Basic Zm9vOmJhcg=="}], "basic"),
        ([{"name": "Authorization", "value": "Digest username=fake"}], "digest"),
        ([{"name": "x-api-key", "value": "fake"}], "api-key"),
    ]
    for headers, expected in cases:
        parsed, _ = parse_entry(har_entry(headers=headers))
        assert expected in classify_auth(parsed).types


def test_authorization_scheme_word_only_never_value():
    from har_harvest.har import parse_entry
    from har_harvest.inventory import classify_auth

    parsed, _ = parse_entry(
        har_entry(headers=[{"name": "Authorization", "value": "CustomScheme FAKE_VALUE"}])
    )
    info = classify_auth(parsed)
    assert info.types == ["authorization-customscheme"]
    assert "FAKE_VALUE" not in str(info.types)


def test_cookie_auth_detected_from_header_and_array():
    from har_harvest.har import parse_entry
    from har_harvest.inventory import classify_auth

    parsed, _ = parse_entry(
        har_entry(headers=[{"name": "Cookie", "value": "session_id=FAKE; other=1"}])
    )
    assert "cookie" in classify_auth(parsed).types
    parsed, _ = parse_entry(har_entry(cookies=[{"name": "sid", "value": "FAKE"}]))
    assert "cookie" in classify_auth(parsed).types
    # Cookie names recorded, values not retained anywhere in the entry model.
    assert parsed.request_cookie_names == ["sid"]


def test_multiple_documents_merge(sample_har, clean_har):
    inventory = build_inventory(
        [load_har_file(sample_har), load_har_file(clean_har)]
    )
    assert inventory.totals["parsed"] == 24
    ping = find_op(inventory, "GET", "/v1/ping")
    assert ping.count == 1
    sources = ping.to_dict()["sources"]
    assert sources == {"clean.har": 1}


def test_x_tenant_header_captured_as_header_param(sample_inventory):
    op = find_op(sample_inventory, "POST", "/v1/notes")
    headers = {p["name"].lower(): p for p in op.to_dict()["header_parameters"]}
    assert "x-tenant-id" in headers
    # The api-key header is a security scheme, not a plain parameter.
    assert "x-api-key" not in headers


def test_no_auth_entry_counts_as_none():
    from conftest import inventory_from_entries

    inventory = inventory_from_entries([har_entry()])
    op = inventory.operations[0]
    assert op.auth["none"] == 1


def test_missing_response_operation_has_no_status_codes():
    from conftest import inventory_from_entries

    inventory = inventory_from_entries([har_entry(drop_response=True)])
    op = inventory.operations[0]
    assert op.to_dict()["status_codes"] == {}


def test_blank_authorization_headers_are_not_auth():
    from conftest import inventory_from_entries

    inventory = inventory_from_entries(
        [
            har_entry(
                headers=[
                    {"name": "Authorization", "value": ""},
                    {"name": "X-Api-Key", "value": "   "},
                ]
            )
        ]
    )
    op = inventory.operations[0]
    assert dict(op.auth) == {"none": 1}


def test_deeply_nested_json_body_is_unparseable_not_a_crash():
    entry = har_entry(
        method="POST",
        url="https://api.example.invalid/v1/deep",
        post_data={
            "mimeType": "application/json",
            "text": "[" * 20000 + "]" * 20000,
        },
    )
    inventory = build_inventory([doc_from_entries([entry])])
    op = find_op(inventory, "POST", "/v1/deep")
    assert op.body_kinds["unparseable"] == 1


def test_userinfo_counts_as_an_auth_type():
    from conftest import inventory_from_entries

    inventory = inventory_from_entries(
        [har_entry(url="https://fakeuser:fakepass99@api.example.invalid/v1/x")]
    )
    op = inventory.operations[0]
    assert op.auth["url-userinfo"] == 1
    assert "none" not in op.auth
