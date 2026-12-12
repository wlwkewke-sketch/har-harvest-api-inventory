from har_harvest.templating import template_one, templatize_paths


def test_numeric_segment_named_from_collection():
    assert template_one("/v1/users/42") == "/v1/users/{userId}"


def test_uuid_segment_named_from_collection():
    path = "/v1/users/3fa9c1e2-1234-4abc-9def-0123456789ab"
    assert template_one(path) == "/v1/users/{userId}"


def test_long_hex_segment_is_templated():
    assert template_one("/v1/items/64f1a2b3c4d5e6f708192a3b") == "/v1/items/{itemId}"


def test_numeric_with_extension_keeps_extension():
    assert template_one("/v1/files/123.json") == "/v1/files/{fileId}.json"


def test_long_hex_with_extension_keeps_extension():
    path = "/v1/files/64f1a2b3c4d5e6f708192a3b.json"
    assert template_one(path) == "/v1/files/{fileId}.json"


def test_numeric_with_multiple_extensions_keeps_them():
    assert template_one("/v1/files/123.tar.gz") == "/v1/files/{fileId}.tar.gz"


def test_nested_ids_get_distinct_names():
    result = templatize_paths(["/v1/users/42/orders/7", "/v1/users/9/orders/3"])
    assert result["/v1/users/42/orders/7"].template == "/v1/users/{userId}/orders/{orderId}"
    assert result["/v1/users/9/orders/3"].template == "/v1/users/{userId}/orders/{orderId}"


def test_version_segment_is_never_a_parameter():
    assert template_one("/v2/users/42") == "/v2/users/{userId}"
    assert template_one("/v1/status") == "/v1/status"


def test_bare_numeric_segments_get_unique_names():
    assert template_one("/42/99") == "/{id}/{id2}"


def test_short_hex_word_is_not_an_id():
    assert template_one("/v1/items/deadbeef") == "/v1/items/deadbeef"


def test_collection_names_are_not_merged_by_slug_pass():
    paths = [
        "/v1/users/42",
        "/v1/items/64f1a2b3c4d5e6f708192a3b",
        "/v1/files/123.json",
        "/v1/reports/456",
    ]
    result = templatize_paths(paths)
    templates = {value.template for value in result.values()}
    assert "/v1/users/{userId}" in templates
    assert "/v1/items/{itemId}" in templates
    assert "/v1/files/{fileId}.json" in templates
    assert "/v1/reports/{reportId}" in templates
    assert len(templates) == 4


def test_three_slugs_in_final_slot_merge():
    paths = ["/v1/posts/hello-world", "/v1/posts/second-post", "/v1/posts/third-post"]
    result = templatize_paths(paths)
    assert {value.template for value in result.values()} == {"/v1/posts/{postId}"}
    params = result["/v1/posts/hello-world"].params
    assert params[0].name == "postId"
    assert params[0].kind == "slug"


def test_two_slugs_do_not_merge():
    paths = ["/v1/posts/hello-world", "/v1/posts/second-post"]
    result = templatize_paths(paths)
    assert result["/v1/posts/hello-world"].template == "/v1/posts/hello-world"
    assert result["/v1/posts/second-post"].template == "/v1/posts/second-post"


def test_reserved_literals_stay_literal():
    paths = ["/users/me", "/users/settings", "/users/profile", "/users/search"]
    result = templatize_paths(paths)
    assert result["/users/me"].template == "/users/me"
    assert result["/users/settings"].template == "/users/settings"


def test_decimal_segment_is_not_a_numeric_extension():
    assert template_one("/v1/prices/1.5") == "/v1/prices/1.5"


def test_multiword_collection_names_the_head_noun():
    assert template_one("/v1/user-profiles/42") == "/v1/user-profiles/{userProfileId}"


def test_irregular_plural_collection_names():
    assert template_one("/v1/news/42") == "/v1/news/{newsId}"


def test_root_path():
    assert template_one("/") == "/"
    assert template_one("/v1/") == "/v1"
